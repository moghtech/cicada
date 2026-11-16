//! Host-wide locks: one run of a module (and one k3s cluster) per
//! host at a time.
//!
//! Every name a run takes outside its checkout (the database
//! `cicada_e2e_<module>` on the shared Postgres, container names,
//! fixed ports, `/dev/shm` directories) derives from the module
//! alone. A second run of the module from another checkout (a
//! worktree, a second clone) would take the first run's leftovers for
//! its own, force-drop its database and remove its containers, then
//! talk to the first run's Core on the shared port. The lock makes
//! that second run fail at its start instead, naming the holder.

use std::{
  fs::{File, TryLockError},
  io::{Read as _, Seek as _, Write as _},
  path::PathBuf,
};

use mogh_error::anyhow::{self, Context as _, anyhow};

/// An exclusive `flock` on `/tmp/cicada-e2e-<name>.lock`, held until
/// dropped. The kernel releases it with the process, so a killed run
/// never leaves it behind.
pub struct HostLock {
  _file: File,
}

impl HostLock {
  /// Takes the lock without waiting: when another run holds it, an
  /// error naming that run (its pid, checkout and test binary, which
  /// it writes into the file).
  pub fn acquire(name: &str) -> anyhow::Result<HostLock> {
    let path = lock_path(name);
    let mut file = File::options()
      .read(true)
      .write(true)
      .create(true)
      .truncate(false)
      .open(&path)
      .with_context(|| {
        format!("Failed to open the lock file {}", path.display())
      })?;
    match file.try_lock() {
      Ok(()) => {}
      Err(TryLockError::WouldBlock) => {
        let mut holder = String::new();
        let _ = file.read_to_string(&mut holder);
        return Err(anyhow!(
          "another e2e run holds {name} on this host ({}): {}. One \
          run per module per host: wait for it to finish, or stop it",
          path.display(),
          holder.trim(),
        ));
      }
      Err(TryLockError::Error(e)) => {
        return Err(e).with_context(|| {
          format!("Failed to lock {}", path.display())
        });
      }
    }
    // Names this run for the next one to find the lock held.
    let holder = format!(
      "pid {}, checkout {}, test binary {}",
      std::process::id(),
      crate::repo_root().display(),
      std::env::current_exe()
        .map(|exe| exe.display().to_string())
        .unwrap_or_default(),
    );
    file.set_len(0)?;
    file.rewind()?;
    file.write_all(holder.as_bytes())?;
    Ok(HostLock { _file: file })
  }
}

/// `/tmp` itself rather than `std::env::temp_dir()`: `TMPDIR` differs
/// between shells and sandboxes, and two runs only exclude each other
/// when they agree on the path.
fn lock_path(name: &str) -> PathBuf {
  PathBuf::from("/tmp").join(format!("cicada-e2e-{name}.lock"))
}
