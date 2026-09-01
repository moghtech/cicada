use std::{
  collections::HashMap, path::PathBuf, str::FromStr, time::Duration,
};

use anyhow::{Context as _, anyhow};
use cicada_client::entities::filesystem::{
  FilesystemId, FilesystemRecord,
};

use crate::config::periphery_config;

#[derive(Debug, Clone)]
pub struct FilesystemMountOptions {
  pub name: String,
  pub filesystem: FilesystemId,
  pub remote_path: Option<PathBuf>,
  pub local_mountpoint: PathBuf,
  pub kind: MountKind,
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
}

fn default_sync_interval() -> Duration {
  let interval = &periphery_config().default_sync_interval;
  parse_duration(interval).unwrap_or_else(|e| {
    warn!(
      "Failed to parse default_sync_interval from {interval} | {e:#} | using 60s"
    );
    Duration::from_secs(60)
  })
}

/// Parses durations like `60`, `60s`, `5m`, `2h`, `1d`.
/// Bare numbers are seconds.
fn parse_duration(input: &str) -> anyhow::Result<Duration> {
  let input = input.trim();
  let (value, unit) = match input.find(|c: char| !c.is_ascii_digit())
  {
    Some(i) => input.split_at(i),
    None => (input, "s"),
  };
  let value = value
    .parse::<u64>()
    .with_context(|| format!("Invalid duration value in {input}"))?;
  let secs = match unit.trim() {
    "s" => value,
    "m" => value * 60,
    "h" => value * 60 * 60,
    "d" => value * 60 * 60 * 24,
    unit => {
      return Err(anyhow!(
        "Invalid duration unit '{unit}', expected one of: s, m, h, d"
      ));
    }
  };
  Ok(Duration::from_secs(secs))
}

/// Splits a spec's parameters (everything after the first `|`) into
/// a `key -> value` map. Entries without a `=` are dropped with a
/// warning: `app|rw` silently meaning something other than
/// `app|rw=true` would be a trap.
fn parse_kv_map(rest: &str) -> HashMap<&str, &str> {
  rest
    .split('|')
    .flat_map(|kv_pair| {
      let kv_pair = kv_pair.trim();
      match kv_pair.split_once('=') {
        Some((k, v)) => Some((k.trim(), v.trim())),
        None => {
          if !kv_pair.is_empty() {
            warn!(
              "Ignoring mount spec parameter '{kv_pair}' without a value | write '{kv_pair}=true'"
            );
          }
          None
        }
      }
    })
    .collect()
}

/// A boolean parameter: `true` / `false` (case insensitive).
/// Anything else warns and falls back to the default, so a typo
/// never silently flips a mount's behavior.
fn parse_bool(
  kv_map: &HashMap<&str, &str>,
  key: &str,
  default: bool,
) -> bool {
  match kv_map.get(key) {
    None => default,
    Some(value) => match value.to_ascii_lowercase().as_str() {
      "true" => true,
      "false" => false,
      _ => {
        warn!(
          "Invalid mount spec parameter {key}={value} (expected true or false) | using {default}"
        );
        default
      }
    },
  }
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

#[derive(Debug, Clone, Copy)]
pub enum MountKind {
  Tmpfs,
  Fuse,
}

impl FromStr for MountKind {
  type Err = anyhow::Error;
  fn from_str(s: &str) -> Result<Self, Self::Err> {
    match s {
      "tmpfs" => Ok(MountKind::Tmpfs),
      "fuse" => Ok(MountKind::Fuse),
      other => Err(anyhow!("Unexpected mount kind: {other}")),
    }
  }
}

impl FilesystemMountOptions {
  pub fn parse(
    filesystem_spec: &str,
    filesystems: &[FilesystemRecord],
  ) -> anyhow::Result<FilesystemMountOptions> {
    let filesystem_spec = filesystem_spec.trim();

    let Some((name_or_id, rest)) = filesystem_spec
      .split_once('|')
      .map(|(f, s)| (f.trim(), s.trim()))
    else {
      let filesystem = filesystems
        .iter()
        .find(|fs| {
          fs.name == filesystem_spec || fs.id.0 == filesystem_spec
        })
        .with_context(|| {
          format!("No filesystem found matching {filesystem_spec}")
        })?;

      return Ok(FilesystemMountOptions {
        name: filesystem.name.clone(),
        filesystem: filesystem.id.clone(),
        remote_path: None,
        local_mountpoint: periphery_config()
          .default_mount_root
          .join(filesystem_spec),
        kind: MountKind::Tmpfs,
        rw: false,
        interpolated: true,
        environments: Vec::new(),
        uid: None,
        gid: None,
        allow: Vec::new(),
        sync_interval: default_sync_interval(),
        clear_on_shutdown: true,
      });
    };

    let filesystem = filesystems
      .iter()
      .find(|fs| fs.name == name_or_id || fs.id.0 == name_or_id)
      .with_context(|| {
        format!("No filesystem found matching {name_or_id}")
      })?;

    let kv_map = parse_kv_map(rest);

    let path = kv_map
      .get("path")
      .or(kv_map.get("folder"))
      .or(kv_map.get("file"))
      .or(kv_map.get("remote"))
      .map(PathBuf::from);

    let kind = MountKind::from_str(
      kv_map
        .get("kind")
        .or(kv_map.get("type"))
        .unwrap_or(&"tmpfs"),
    )?;

    // Relative mountpoints resolve under the filesystem's own
    // directory in the mount root. Without a mountpoint, a remote
    // path is placed there under its own name, so eg. `path=a/b.yaml`
    // ends up at `$root/$name/b.yaml`.
    let base =
      periphery_config().default_mount_root.join(&filesystem.name);
    let mountpoint = match kv_map.get("mount").or(kv_map.get("local"))
    {
      Some(mount) => base.join(mount),
      None => match path.as_ref().and_then(|path| path.file_name()) {
        Some(name) => base.join(name),
        None => base,
      },
    };

    let rw = parse_bool(&kv_map, "rw", false);

    // The default is the opposite of rw: an editing surface works
    // on the raw templates, a read only mount gets resolved files.
    let interpolated = parse_bool(&kv_map, "interpolated", !rw);

    // Pushing interpolated contents back would overwrite the secret
    // templates in Cicada with the resolved secret values.
    if matches!(kind, MountKind::Tmpfs) && rw && interpolated {
      return Err(anyhow!(
        "tmpfs mounts cannot combine rw=true with interpolated=true | local changes are synced back to Cicada, which would leak interpolated secrets into the source files"
      ));
    }

    let environments = kv_map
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
      .unwrap_or_default();

    let (uid, gid) = parse_uid_gid(&kv_map);

    let allow = kv_map
      .get("allow")
      .map(|allow| {
        allow
          .split([',', '+'])
          .filter_map(|uid| {
            let (uid, rw) = uid
              .split_once(':')
              .map(|(uid, rw)| (uid, rw == "rw"))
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

    Ok(FilesystemMountOptions {
      name: filesystem.name.clone(),
      filesystem: filesystem.id.clone(),
      remote_path: path,
      local_mountpoint: mountpoint,
      kind,
      interpolated,
      environments,
      rw,
      uid,
      gid,
      allow,
      sync_interval,
      clear_on_shutdown,
    })
  }
}

/// An environment file mount: the merged secrets of one or
/// more environments, kept written to a file in `.env` syntax.
/// See the `environments` field of the periphery config.
#[derive(Debug, Clone)]
pub struct EnvironmentMountOptions {
  /// Display name for logs: the environments as configured,
  /// joined with `,`.
  pub name: String,
  /// The environments merged into the file, each by name or id,
  /// passed to Core in order: later environments win on secret
  /// name collisions.
  pub environments: Vec<String>,
  /// The file the merged env file is written to.
  pub local_mountpoint: PathBuf,
  pub uid: Option<u32>,
  pub gid: Option<u32>,
  /// How often the file is re-fetched from Core.
  pub sync_interval: Duration,
  /// Whether the file contents are cleared (truncated) on shutdown.
  pub clear_on_shutdown: bool,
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

    // Relative mountpoints resolve under the mount root. Without a
    // mountpoint, the file is named after the environments.
    let root = &periphery_config().default_mount_root;
    let local_mountpoint =
      match kv_map.get("mount").or(kv_map.get("local")) {
        Some(mount) => root.join(mount),
        None => root.join(format!("{}.env", environments.join("-"))),
      };

    let (uid, gid) = parse_uid_gid(&kv_map);

    Ok(EnvironmentMountOptions {
      name: environments.join(","),
      environments,
      local_mountpoint,
      uid,
      gid,
      sync_interval: parse_sync_interval(&kv_map),
      clear_on_shutdown: parse_clear_on_shutdown(&kv_map),
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn parses_durations() {
    assert_eq!(
      parse_duration("60").unwrap(),
      Duration::from_secs(60)
    );
    assert_eq!(
      parse_duration("90s").unwrap(),
      Duration::from_secs(90)
    );
    assert_eq!(
      parse_duration("5m").unwrap(),
      Duration::from_secs(5 * 60)
    );
    assert_eq!(
      parse_duration("2h").unwrap(),
      Duration::from_secs(2 * 60 * 60)
    );
    assert_eq!(
      parse_duration("1d").unwrap(),
      Duration::from_secs(24 * 60 * 60)
    );
    assert_eq!(
      parse_duration(" 30 s ").unwrap(),
      Duration::from_secs(30)
    );
    assert!(parse_duration("").is_err());
    assert!(parse_duration("m").is_err());
    assert!(parse_duration("5x").is_err());
    assert!(parse_duration("1.5m").is_err());
  }

  #[test]
  fn resolves_mountpoints_under_root_and_name() {
    let filesystems = [FilesystemRecord {
      id: FilesystemId("id-1".into()),
      name: "app".into(),
      checkpointing: Default::default(),
      interpolation: Default::default(),
      encryption_key: None,
      unrotated_nodes: 0,
      provider: None,
      repo: None,
      link: None,
      git_ref: None,
      subpath: String::new(),
      synced_commit: None,
      last_sync: None,
      last_error: None,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    }];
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
  }

  #[test]
  fn parses_environments_in_order() {
    let filesystems = [FilesystemRecord {
      id: FilesystemId("id-1".into()),
      name: "app".into(),
      checkpointing: Default::default(),
      interpolation: Default::default(),
      encryption_key: None,
      unrotated_nodes: 0,
      provider: None,
      repo: None,
      link: None,
      git_ref: None,
      subpath: String::new(),
      synced_commit: None,
      last_sync: None,
      last_error: None,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    }];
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
  fn parses_environment_mount_specs() {
    let root = periphery_config().default_mount_root.clone();

    let options = EnvironmentMountOptions::parse("env1").unwrap();
    assert_eq!(options.environments, vec!["env1".to_string()]);
    assert_eq!(options.local_mountpoint, root.join("env1.env"));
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
    assert_eq!(options.local_mountpoint, root.join("base-prod.env"));

    assert!(EnvironmentMountOptions::parse("").is_err());
    assert!(EnvironmentMountOptions::parse("|mount=x.env").is_err());
  }
}
