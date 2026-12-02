//! What a FUSE mount serves, as far as its change hooks can tell
//! without reading any contents.
//!
//! A FUSE mount writes nothing, so its hooks hear of changes from
//! the events Core pushes (see [super::filesystem_changed] and
//! [super::environments_changed]), which are coarser than what one
//! mount serves: an environments event comes for any environment a
//! mount of the device names, a filesystem event for any change in
//! the filesystem, outside a `remote=` mount's folder too. Firing on
//! the event alone restarted applications for changes they never
//! see. So the part an event concerns is looked at again ([probe])
//! and compared with the last look before the hooks fire: the
//! mount's environments' fingerprint (Core's hash of their secret
//! material, which the environment mounts compare too, see
//! [crate::secrets]), or the listing below the folder a `remote=`
//! mount serves.

use std::{os::unix::ffi::OsStrExt as _, path::PathBuf};

use anyhow::Context as _;
use cicada_client::{
  api::read::{GetFilesystem, ListNodes},
  entities::node::NodeKind,
};
use sha2::Digest as _;

use super::EventMount;
use crate::filesystem::safe::MAX_DEPTH;

/// What an event says may have changed of a FUSE mount.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Probe {
  /// The secret material of its environments (interpolated
  /// mounts).
  Secrets,
  /// The nodes below the folder it serves (`remote=` mounts).
  Listing,
}

/// The current state of what `probe` concerns of `mount`, to
/// compare with the last one: `None` when it cannot be told (secret
/// material Core cannot fingerprint, a mapping's remote store
/// exposing no metadata). Blocking: Core requests.
pub fn probe(
  mount: &EventMount,
  probe: Probe,
) -> anyhow::Result<Option<Vec<u8>>> {
  match probe {
    Probe::Secrets => {
      let (fingerprint, volatile) = crate::secrets::fingerprint(
        mount.transport,
        &mount.mount.environments,
        &[],
      )?;
      Ok((!volatile).then(|| fingerprint.into_bytes()))
    }
    Probe::Listing => listing(mount).map(Some),
  }
}

/// A digest of everything below the folder a `remote=` mount serves,
/// metadata only (no content read, nothing Core audits): every
/// node's path below it, kind, mode, interpolation mode and
/// `updated_at` (which Core bumps on any change of the node), the
/// folder's own included. An interpolated mount adds the
/// filesystem's interpolation mode, which the nodes on `Inherit`
/// take without their `updated_at` moving. No deeper than the
/// mounts go ([MAX_DEPTH]).
fn listing(mount: &EventMount) -> anyhow::Result<Vec<u8>> {
  let path = mount
    .path
    .as_ref()
    .context("Only a path= mount's listing is probed")?;
  let api = crate::api(mount.transport);
  let mut hasher = sha2::Sha256::new();
  if mount.interpolated {
    let filesystem = api
      .read(GetFilesystem {
        id: mount.filesystem.0.clone(),
      })
      .context("Failed to get filesystem")?;
    hasher.update(format!("{:?}\0", filesystem.interpolation));
  }
  // By its metadata, as the mount finds its root: a device granted
  // the folder's contents (`<folder>/*`) lists the folder, and may
  // not read it by path. A look which fails counts as a change.
  let folder = crate::filesystem::find_remote(
    mount.transport,
    &mount.filesystem,
    path,
    false,
    &[],
  )?;
  hasher.update(format!(
    "{:?}|{:?}|{:?}\0",
    folder.perm, folder.interpolation, folder.updated_at
  ));
  let mut pending = vec![(folder.inode, PathBuf::new(), 1)];
  while let Some((parent, rel, depth)) = pending.pop() {
    let mut items = api
      .read(ListNodes::all(mount.filesystem.clone(), parent))
      .with_context(|| {
        format!("Failed to list nodes under {rel:?}")
      })?;
    // Listing order is Core's: the digest must not depend on it.
    items.sort_by(|a, b| a.name.cmp(&b.name));
    for item in items {
      let rel = rel.join(&item.name);
      hasher.update(rel.as_os_str().as_bytes());
      hasher.update(format!(
        "\0{:?}|{:?}|{:?}|{:?}\0",
        item.kind, item.perm, item.interpolation, item.updated_at
      ));
      if item.kind == NodeKind::Folder && depth < MAX_DEPTH {
        pending.push((item.inode, rel, depth + 1));
      }
    }
  }
  Ok(hasher.finalize().to_vec())
}
