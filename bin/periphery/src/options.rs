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
  pub uid: Option<u32>,
  pub gid: Option<u32>,
  /// How often tmpfs mounts re-sync contents
  /// from the source filesystem. Unused for fuse.
  pub sync_interval: Duration,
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
        uid: None,
        gid: None,
        allow: Vec::new(),
        sync_interval: default_sync_interval(),
      });
    };

    let filesystem = filesystems
      .iter()
      .find(|fs| fs.name == name_or_id || fs.id.0 == name_or_id)
      .with_context(|| {
        format!("No filesystem found matching {name_or_id}")
      })?;

    let kv_map = rest
      .split('|')
      .flat_map(|kv_pair| {
        let kv_pair = kv_pair.trim();

        let (k, v) = kv_pair.split_once('=')?;

        Some((k.trim(), v.trim()))
      })
      .collect::<HashMap<_, _>>();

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

    let mountpoint = periphery_config().default_mount_root.join(
      *kv_map
        .get("mount")
        .or(kv_map.get("local"))
        .unwrap_or(&filesystem.name.as_str()),
    );

    let rw = *kv_map.get("rw").unwrap_or(&"false") == "true";

    let interpolated = kv_map
      .get("interpolated")
      .map(|v| v == &"true")
      // Otherwise the default is opposite of rw
      .unwrap_or(!rw);

    // Pushing interpolated contents back would overwrite the secret
    // templates in Cicada with the resolved secret values.
    if matches!(kind, MountKind::Tmpfs) && rw && interpolated {
      return Err(anyhow!(
        "tmpfs mounts cannot combine rw=true with interpolated=true | local changes are synced back to Cicada, which would leak interpolated secrets into the source files"
      ));
    }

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

    let allow = kv_map
      .get("allow")
      .map(|allow| {
        allow
          .split(',')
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

    let sync_interval = kv_map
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
      .unwrap_or_else(default_sync_interval);

    Ok(FilesystemMountOptions {
      name: filesystem.name.clone(),
      filesystem: filesystem.id.clone(),
      remote_path: path,
      local_mountpoint: mountpoint,
      kind,
      interpolated,
      rw,
      uid,
      gid,
      allow,
      sync_interval,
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
}
