use std::{
  sync::atomic::Ordering,
  time::{Duration, Instant},
};

use futures_util::{StreamExt as _, stream::FuturesUnordered};

use anyhow::Context as _;

use crate::{
  config::{filesystem_mount_options, periphery_config},
  options::FilesystemMountOptions,
};

/// Creates the default mount root if missing and applies the
/// configured permissions to it.
fn ensure_mount_root(
  all_options: &[FilesystemMountOptions],
) -> anyhow::Result<()> {
  use std::os::unix::fs::PermissionsExt as _;

  let config = periphery_config();
  let root = &config.default_mount_root;

  // Mounts which grant other uids access need them to be able to
  // traverse the root. Configuring a uid means the user intends
  // exactly that, so without an explicit perm the root opens up
  // just enough (execute only, no listing) when any mount needs it.
  let own_uid = unsafe { libc::getuid() };
  let needs_traversal = all_options.iter().any(|options| {
    let other_uid = options.uid.is_some_and(|uid| uid != own_uid);
    (other_uid || !options.allow.is_empty())
      && options.local_mountpoint.starts_with(root)
  });

  let perm = match config.default_mount_root_perm.trim() {
    "" if needs_traversal => 0o711,
    "" => 0o700,
    configured => u32::from_str_radix(
      configured.trim_start_matches("0o"),
      8,
    )
    .with_context(|| {
      format!(
        "Invalid default_mount_root_perm {configured:?}, expected an octal mode like 0700"
      )
    })?,
  };

  let user = resolve_user(&config.default_mount_root_user)?;
  let gid = match config.default_mount_root_group.trim() {
    "" => user.map(|(_, primary_gid)| primary_gid),
    group => Some(resolve_group(group)?),
  };
  let uid = user.map(|(uid, _)| uid);

  std::fs::create_dir_all(root).with_context(|| {
    format!("Failed to create mount root {root:?}")
  })?;
  if uid.is_some() || gid.is_some() {
    std::os::unix::fs::chown(root, uid, gid).with_context(|| {
      format!(
        "Failed to set owner {}:{} on mount root {root:?} | changing ownership requires root",
        uid.map(|uid| uid.to_string()).unwrap_or_else(|| "-".into()),
        gid.map(|gid| gid.to_string()).unwrap_or_else(|| "-".into()),
      )
    })?;
  }
  // After chown, which clears setuid / setgid bits.
  std::fs::set_permissions(
    root,
    std::fs::Permissions::from_mode(perm),
  )
  .with_context(|| {
    format!(
      "Failed to set permissions {perm:o} on mount root {root:?}"
    )
  })?;
  info!(
    "Ensured mount root {root:?} with permissions {perm:04o}{}",
    match (uid, gid) {
      (None, None) => String::new(),
      (uid, gid) => format!(
        " and owner {}:{}",
        uid.map(|uid| uid.to_string()).unwrap_or_else(|| "-".into()),
        gid.map(|gid| gid.to_string()).unwrap_or_else(|| "-".into()),
      ),
    }
  );

  // An explicitly configured perm is respected, but flag it when it
  // locks out uids that mounts were configured for.
  if needs_traversal && perm & 0o011 == 0 {
    warn!(
      "Some filesystems grant access to other uids, but default_mount_root_perm {perm:04o} does not let them traverse {root:?} | consider 0711"
    );
  }

  Ok(())
}

/// Resolves a user name or numeric uid to `(uid, primary gid)`.
/// Empty input resolves to None.
fn resolve_user(user: &str) -> anyhow::Result<Option<(u32, u32)>> {
  let user = user.trim();
  if user.is_empty() {
    return Ok(None);
  }
  let cuser = std::ffi::CString::new(user)
    .context("default_mount_root_user contains a null byte")?;
  // getpwnam also resolves numeric strings on glibc, but not
  // everywhere, so handle those first. A numeric uid with no passwd
  // entry has no known primary group, so the gid falls back to it.
  let pw = unsafe { libc::getpwnam(cuser.as_ptr()) };
  if !pw.is_null() {
    let pw = unsafe { &*pw };
    return Ok(Some((pw.pw_uid, pw.pw_gid)));
  }
  if let Ok(uid) = user.parse::<u32>() {
    let pw = unsafe { libc::getpwuid(uid) };
    let gid = if pw.is_null() {
      uid
    } else {
      unsafe { (*pw).pw_gid }
    };
    return Ok(Some((uid, gid)));
  }
  Err(anyhow::anyhow!(
    "Unknown default_mount_root_user {user:?}, expected a user name or numeric uid"
  ))
}

/// Resolves a group name or numeric gid.
fn resolve_group(group: &str) -> anyhow::Result<u32> {
  let cgroup = std::ffi::CString::new(group)
    .context("default_mount_root_group contains a null byte")?;
  let gr = unsafe { libc::getgrnam(cgroup.as_ptr()) };
  if !gr.is_null() {
    return Ok(unsafe { (*gr).gr_gid });
  }
  group.parse::<u32>().map_err(|_| {
    anyhow::anyhow!(
      "Unknown default_mount_root_group {group:?}, expected a group name or numeric gid"
    )
  })
}

const INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// A mount that stays up at least this long is considered healthy,
/// so the next failure starts back at INITIAL_BACKOFF.
const BACKOFF_RESET_AFTER: Duration = Duration::from_secs(15);

pub async fn filesystems() -> anyhow::Result<()> {
  // Each task resolves to whether it gave up on its filesystem.
  let mut handles =
    FuturesUnordered::<tokio::task::JoinHandle<bool>>::new();

  let all_options =
    tokio::task::spawn_blocking(filesystem_mount_options).await?;

  tokio::task::spawn_blocking(|| ensure_mount_root(all_options))
    .await??;

  for (i, options) in all_options.iter().enumerate() {
    if let Some(other) =
      all_options.iter().enumerate().find(|(other_i, other)| {
        *other_i != i
          && options
            .local_mountpoint
            .starts_with(&other.local_mountpoint)
          && (options.local_mountpoint != other.local_mountpoint
            || *other_i < i)
      })
    {
      error!(
        "Refusing to mount filesystem {} at {:?} | It is nested inside (or duplicates) the mountpoint {:?} of filesystem {}",
        options.name,
        options.local_mountpoint,
        other.1.local_mountpoint,
        other.1.name
      );
      continue;
    }

    handles.push(tokio::task::spawn_blocking(move || {
      let mut backoff = INITIAL_BACKOFF;
      loop {
        let mounted_at = Instant::now();

        if let Err(e) = crate::filesystem::mount(options.clone()) {
          if e
            .downcast_ref::<crate::filesystem::Unrecoverable>()
            .is_some()
          {
            error!(
              "Giving up on filesystem {} | {e:#}",
              options.name
            );
            return true;
          }
          error!(
            "Failed to mount filesystem {} | {e:#}",
            options.name
          )
        } else if !crate::SHOULD_SHUTDOWN.load(Ordering::SeqCst) {
          warn!(
            "Filesystem {} mount has finished unexpectedly",
            options.name
          )
        }

        if crate::SHOULD_SHUTDOWN.load(Ordering::SeqCst) {
          return false;
        }

        // A mount that survived for a while *was* healthy, so its next
        // failure gets a fresh backoff instead of the escalated one.
        if mounted_at.elapsed() >= BACKOFF_RESET_AFTER {
          backoff = INITIAL_BACKOFF;
        }

        info!(
          "Remounting filesystem {} in {}s",
          options.name,
          backoff.as_secs()
        );

        if crate::sleep_unless_shutdown(backoff) {
          return false;
        }

        backoff = (backoff * 2).min(MAX_BACKOFF);
      }
    }));
  }

  // Poll sync tasks for early exit
  let mut given_up = 0;
  while let Some(res) = handles.next().await {
    match res {
      Ok(true) => given_up += 1,
      Ok(false) => {}
      Err(e) => error!("Task failure: {e:?}"),
    }
  }

  if crate::should_shutdown() {
    info!("All filesystem tasks have stopped");
    Ok(())
  } else if given_up > 0 {
    Err(anyhow::anyhow!(
      "{given_up} filesystem(s) could not be mounted, exiting"
    ))
  } else {
    info!("No mounts are active, exiting...");
    Ok(())
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn resolves_users_and_groups_by_name_or_id() {
    assert_eq!(resolve_user("").unwrap(), None);
    assert_eq!(resolve_user("root").unwrap(), Some((0, 0)));
    assert_eq!(resolve_user("0").unwrap(), Some((0, 0)));
    // Numeric uid without a passwd entry: gid falls back to the uid.
    assert_eq!(
      resolve_user("4000000000").unwrap(),
      Some((4000000000, 4000000000))
    );
    assert!(resolve_user("no-such-user-cicada").is_err());

    assert_eq!(resolve_group("root").unwrap(), 0);
    assert_eq!(resolve_group("12345").unwrap(), 12345);
    assert!(resolve_group("no-such-group-cicada").is_err());
  }
}
