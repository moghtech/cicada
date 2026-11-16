//! Executing a plan against Cicada: the push side of an rw sync.

use std::{
  collections::{HashMap, HashSet},
  path::{Path, PathBuf},
};

use anyhow::Context as _;
use cicada_client::{
  MAX_HTTP_BODY_BYTES, RequestTooLarge,
  api::write::{CreateNode, DeleteNode, UpdateNode, UpdateNodeData},
  entities::node::NodeKind,
  ws::MAX_MESSAGE_BYTES,
};

use zeroize::Zeroizing;

use super::{RemoteTree, plan::Op};
use crate::{
  filesystem::safe::FileRead,
  options::{FilesystemMountOptions, Transport},
};

/// How a push reads a local file again: the file at `rel` below the
/// mount (`.` for a single file target), through
/// [read_file](crate::filesystem::safe::read_file) from the
/// directory the scan went through. A scan keeps digests only (see
/// [super::plan::scan_local]), so the push reads just the files it
/// sends, one at a time.
pub(super) type ReadLocal<'a> =
  &'a dyn Fn(&Path) -> anyhow::Result<Option<FileRead>>;

/// The contents of the local file at `rel`, read again for the
/// push: exactly what the scan hashed (`digest`), the bytes the plan
/// was made from. None when the file changed since (or went, or
/// grew too large, or got other names): it is not pushed this pass,
/// and the change itself makes the sync run again (see
/// [super::tree_changed_during_sync]), planning it anew.
fn scanned_contents(
  read: ReadLocal,
  rel: &Path,
  digest: &[u8; 32],
) -> anyhow::Result<Option<Vec<u8>>> {
  match read(rel)? {
    Some(FileRead::Read { data, .. })
      if super::digest(&data) == *digest =>
    {
      Ok(Some(data))
    }
    other => {
      if let Some(FileRead::Read { data, .. }) = other {
        drop(Zeroizing::new(data));
      }
      debug!(
        "Not pushing {rel:?} this pass: it changed since the scan | the next pass pushes it"
      );
      Ok(None)
    }
  }
}

/// Room kept in a websocket message for the envelope around a
/// request's params: the device frame (`{"msg":"Write","body":..}`),
/// the request id, the `{"type":..,"params":..}` wrapper and the
/// W3C traceparent. A few hundred bytes in practice.
const FRAME_OVERHEAD: usize = 4096;

/// Room kept in an http request body for the `{"type":..,"params":..}`
/// wrapper around a request's params: 21 bytes plus the request's
/// name.
const HTTP_ENVELOPE_OVERHEAD: usize = 256;

/// The largest file a push over `transport` could send, envelope
/// set aside: one websocket message ([MAX_MESSAGE_BYTES], Core
/// applies the same cap at the upgrade), or one http body (Core
/// reads at most [MAX_HTTP_BODY_BYTES] of it, before the signature
/// is verified). What the scans read up to: a larger local file is
/// left unread (see [super::plan::scan_local]). Whether a request
/// fits is the client's exact check, at the send (see
/// [refused_as_too_large]).
pub(super) const fn request_limit(transport: Transport) -> usize {
  match transport {
    Transport::Ws => MAX_MESSAGE_BYTES - FRAME_OVERHEAD,
    Transport::Http => MAX_HTTP_BODY_BYTES - HTTP_ENVELOPE_OVERHEAD,
  }
}

/// A push refused as too large, the file then left where it is —
/// local, unpushed — with a warning naming it, and the rest of the
/// plan going through: it would fail again on every retry, failing
/// the whole pass. Either the client refused the request unsent, its
/// serialized size (escapes included: a `"` is two bytes, a control
/// character six) over one websocket message or one http body
/// ([RequestTooLarge]: over the websocket an oversized frame would
/// have closed the connection, and with it every mount's sync), or,
/// over http, a proxy in front of Core with a lower limit refused
/// the body (413) before anything was handled. Over the websocket a
/// 413 is Core refusing to send the response of a write it made, a
/// failure of its own.
fn refused_as_too_large(
  transport: Transport,
  rel: &Path,
  e: &anyhow::Error,
) -> bool {
  if let Some(too_large) = e.downcast_ref::<RequestTooLarge>() {
    warn!(
      "Not pushing {rel:?} to Cicada: {too_large} | the file stays on this device only"
    );
    return true;
  }
  if transport != Transport::Http || !crate::api::too_large(e) {
    return false;
  }
  warn!(
    "Not pushing {rel:?} to Cicada: the request body was refused as too large (413, a proxy in front of Core with a lower body limit) | the file stays on this device only | {e:#}"
  );
  true
}

/// A create Core refused for the node itself (400: a name or
/// contents it does not take; 409: a name already taken, say by a
/// node created in Cicada since the fetch), the node then left
/// where it is — local, unpushed — with a warning naming it, and
/// the rest of the plan going through, like [refused_as_too_large]:
/// it would be refused again on every retry, failing the whole
/// pass, the pull included. Any other failure (Core unreachable, a
/// refused grant) fails the push as before.
fn refused_create(rel: &Path, e: &anyhow::Error) -> bool {
  use cicada_client::reqwest::StatusCode;
  let Some(status) = e.downcast_ref::<StatusCode>() else {
    return false;
  };
  if !matches!(
    *status,
    StatusCode::BAD_REQUEST | StatusCode::CONFLICT
  ) {
    return false;
  }
  warn!(
    "Not pushing {rel:?} to Cicada: Core refused to create it ({status}) | it stays on this device only, with everything below it | {e:#}"
  );
  true
}

/// The contents of the file at `rel` as text: Cicada stores files
/// as UTF-8. Anything else (a database, a compiled file the app
/// writes into the mount) is left where it is — local, unpushed —
/// with a warning naming it, like an oversized file
/// ([refused_as_too_large]): pushed, it would fail again on every
/// retry, failing the whole pass, the pull included. The bytes are
/// wiped then: they may be a secret.
fn text(rel: &Path, data: Vec<u8>) -> Option<String> {
  match String::from_utf8(data) {
    Ok(text) => Some(text),
    Err(e) => {
      let reason = e.utf8_error();
      drop(Zeroizing::new(e.into_bytes()));
      warn!(
        "Not pushing {rel:?} to Cicada: its contents are not UTF-8 text ({reason}), which Cicada cannot store | the file stays on this device only"
      );
      None
    }
  }
}

/// The inode of the folder a node at `rel` is created in: the
/// mount's root for a top level node, else a folder Cicada already
/// has, or one created earlier in this pass (`created`, parents
/// are created first).
fn resolve_parent(
  rel: &Path,
  remote: &RemoteTree,
  created: &HashMap<PathBuf, u64>,
) -> anyhow::Result<u64> {
  match rel.parent() {
    Some(parent) if parent.components().count() > 0 => remote
      .nodes
      .get(parent)
      .map(|r| r.inode)
      .or_else(|| created.get(parent).copied())
      .with_context(|| {
        format!("Cannot create {rel:?}, parent folder is unknown")
      }),
    _ => Ok(remote.root_inode),
  }
}

/// What [execute] did with a plan.
#[derive(Debug, Default)]
pub(super) struct PushOutcome {
  /// Whether any change reached Cicada (the remote tree is then
  /// fetched again).
  pub(super) pushed: bool,
  /// The new local files and folders the push left where they are,
  /// unpushed (too large for one request, contents Cicada cannot
  /// store, a create Core refused, see [refused_create]), a folder
  /// with everything below it. Not in Cicada, they must survive the
  /// prune that follows: they stay on this device only, and are
  /// tried (and warned about) again on every pass.
  pub(super) left_local: HashSet<PathBuf>,
}

#[instrument(
  "TmpfsPush",
  skip_all,
  fields(filesystem = options.name, ops = ops.len())
)]
pub(super) fn execute(
  options: &FilesystemMountOptions,
  remote: &RemoteTree,
  ops: Vec<Op>,
  read: ReadLocal,
) -> anyhow::Result<PushOutcome> {
  let mut outcome = PushOutcome::default();
  // Inodes of folders created in this pass,
  // so their children can be created under them.
  let mut created = HashMap::<PathBuf, u64>::new();

  for op in ops {
    match op {
      Op::Create { rel, node } => {
        // Below a folder left local (parents come first): it has
        // no parent in Cicada, and stays local with it.
        if rel
          .ancestors()
          .skip(1)
          .any(|ancestor| outcome.left_local.contains(ancestor))
        {
          outcome.left_local.insert(rel);
          continue;
        }
        let parent = resolve_parent(&rel, remote, &created)?;
        let data = match node.kind {
          NodeKind::Folder => None,
          NodeKind::File => {
            // Changed since the scan, or not text: it stays local,
            // and must survive the prune that follows.
            let Some(contents) =
              scanned_contents(read, &rel, &node.digest)?
            else {
              outcome.left_local.insert(rel);
              continue;
            };
            let Some(text) = text(&rel, contents) else {
              outcome.left_local.insert(rel);
              continue;
            };
            Some(text)
          }
        };
        let name = rel
          .file_name()
          .context("Node path has no file name")?
          .to_string_lossy()
          .into_owned();
        let request = CreateNode {
          filesystem: options.filesystem.clone(),
          parent,
          name,
          perm: Some(node.perm as u16),
          kind: node.kind,
          data,
          interpolated: options.interpolated,
          environments: options.environments.clone(),
          ..Default::default()
        };
        info!("Creating {rel:?} in Cicada");
        let entity = match crate::api(options.transport)
          .write(request)
        {
          Ok(entity) => entity,
          Err(e)
            if refused_as_too_large(options.transport, &rel, &e)
              || refused_create(&rel, &e) =>
          {
            outcome.left_local.insert(rel);
            continue;
          }
          Err(e) => {
            return Err(
              e.context(format!("Failed to create {rel:?}")),
            );
          }
        };
        outcome.pushed = true;
        created.insert(rel, entity.inode);
      }
      Op::UpdateData {
        rel, id, digest, ..
      } => {
        let Some(contents) = scanned_contents(read, &rel, &digest)?
        else {
          continue;
        };
        let Some(data) = text(&rel, contents) else {
          continue;
        };
        let request = UpdateNodeData {
          id,
          data,
          interpolated: options.interpolated,
          environments: options.environments.clone(),
          ..Default::default()
        };
        info!("Updating {rel:?} contents in Cicada");
        match crate::api(options.transport).write(request) {
          Ok(_) => outcome.pushed = true,
          Err(e)
            if refused_as_too_large(options.transport, &rel, &e) => {}
          Err(e) => {
            return Err(
              e.context(format!("Failed to update {rel:?}")),
            );
          }
        }
      }
      Op::UpdatePerm { rel, id, perm } => {
        info!("Updating {rel:?} permissions in Cicada");
        crate::api(options.transport)
          .write(UpdateNode {
            id,
            perm: Some(perm as u16),
            ..Default::default()
          })
          .with_context(|| {
            format!("Failed to update {rel:?} permissions")
          })?;
        outcome.pushed = true;
      }
      Op::Delete { rel, id } => {
        info!("Deleting {rel:?} in Cicada");
        crate::api(options.transport)
          .write(DeleteNode {
            id,
            move_children: None,
            interpolated: options.interpolated,
            environments: options.environments.clone(),
          })
          .with_context(|| format!("Failed to delete {rel:?}"))?;
        outcome.pushed = true;
      }
    }
  }

  Ok(outcome)
}

#[cfg(test)]
mod tests {
  use super::{
    super::test_support::{folder, remote},
    *,
  };

  /// What the scans read up to leaves room for the envelope of
  /// one request over the transport: an http body holds 2 MiB, a
  /// websocket message 64 MiB.
  #[test]
  fn scans_read_at_most_what_a_request_carries() {
    assert!(request_limit(Transport::Http) < MAX_HTTP_BODY_BYTES);
    assert!(request_limit(Transport::Ws) < MAX_MESSAGE_BYTES);
    assert!(
      request_limit(Transport::Http) < request_limit(Transport::Ws)
    );
  }

  /// A request the client refused unsent as too large for its
  /// transport (as it builds the error: over http with the 413 of
  /// Core's own refusal on top) leaves the file local, whatever the
  /// transport, and the warning names the sizes.
  #[test]
  fn requests_the_client_refuses_as_too_large_are_left_local() {
    let rel = Path::new("big.bin");
    let websocket = anyhow::Error::new(RequestTooLarge {
      size: MAX_MESSAGE_BYTES + 1,
      limit: MAX_MESSAGE_BYTES,
      websocket: true,
    })
    .context("Failed to send the request");
    assert!(refused_as_too_large(Transport::Ws, rel, &websocket));
    let http = anyhow::Error::new(RequestTooLarge {
      size: MAX_HTTP_BODY_BYTES + 1,
      limit: MAX_HTTP_BODY_BYTES,
      websocket: false,
    })
    .context(cicada_client::reqwest::StatusCode::PAYLOAD_TOO_LARGE);
    assert!(refused_as_too_large(Transport::Http, rel, &http));
  }

  /// An http 413 (a proxy with a lower body limit) leaves the file
  /// local; over the websocket, and for any other failure, the push
  /// fails as before.
  #[test]
  fn only_an_http_413_is_skipped() {
    let rel = Path::new("big.bin");
    let too_large = || {
      anyhow::anyhow!("nginx said no").context(
        cicada_client::reqwest::StatusCode::PAYLOAD_TOO_LARGE,
      )
    };
    assert!(refused_as_too_large(Transport::Http, rel, &too_large()));
    assert!(!refused_as_too_large(Transport::Ws, rel, &too_large()));
    let other = anyhow::anyhow!("no")
      .context(cicada_client::reqwest::StatusCode::BAD_REQUEST);
    assert!(!refused_as_too_large(Transport::Http, rel, &other));
  }

  /// A create Core refuses for the node itself (400, 409) leaves it
  /// local; any other failure fails the push as before.
  #[test]
  fn only_a_create_refused_for_the_node_is_left_local() {
    use cicada_client::reqwest::StatusCode;
    let rel = Path::new("*");
    let refused = |status| {
      anyhow::anyhow!("Core said no")
        .context(status)
        .context("Failed to write")
    };
    assert!(refused_create(rel, &refused(StatusCode::BAD_REQUEST)));
    assert!(refused_create(rel, &refused(StatusCode::CONFLICT)));
    for status in [
      StatusCode::UNAUTHORIZED,
      StatusCode::FORBIDDEN,
      StatusCode::NOT_FOUND,
      StatusCode::PAYLOAD_TOO_LARGE,
      StatusCode::INTERNAL_SERVER_ERROR,
    ] {
      assert!(!refused_create(rel, &refused(status)), "{status}");
    }
    assert!(!refused_create(rel, &anyhow::anyhow!("unreachable")));
  }

  /// Contents that are not UTF-8 (a sqlite database, a `.pyc` the
  /// app writes into an rw mount) cannot be stored in Cicada. Such a
  /// file is left local with a warning, like an oversized one, and
  /// the rest of the plan goes through: failing the whole plan would
  /// fail every pass, the pull included, for as long as the file is
  /// there.
  #[test]
  fn contents_cicada_cannot_store_are_left_local() {
    let options = super::super::test_support::options(PathBuf::from(
      "/nonexistent",
    ));
    let remote = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([(
        PathBuf::from("text.txt"),
        remote(super::super::test_support::file(0o644, "text"), 2),
      )]),
    };
    let local = |rel: &Path| match rel.to_str() {
      Some("app.db") => vec![0xff, 0xfe],
      Some("text.txt") => vec![0xff],
      _ => unreachable!("{rel:?} is not in the plan"),
    };
    let ops = vec![
      Op::Create {
        rel: PathBuf::from("app.db"),
        node: super::super::Node::file(
          0o644,
          local(Path::new("app.db")),
        ),
      },
      Op::UpdateData {
        rel: PathBuf::from("text.txt"),
        id: cicada_client::entities::node::NodeId("id-2".into()),
        digest: super::super::digest(&local(Path::new("text.txt"))),
        size: 1,
      },
    ];
    let read = |rel: &Path| {
      Ok(Some(FileRead::Read {
        perm: 0o644,
        data: local(rel),
      }))
    };
    let outcome = execute(&options, &remote, ops, &read).unwrap();
    // Nothing reached Cicada: no need to fetch it again.
    assert!(!outcome.pushed);
    // The new file must survive the prune after the push. The edit
    // of a file Cicada has needs no such care: prune keeps a path
    // Cicada has.
    assert_eq!(
      outcome.left_local,
      HashSet::from([PathBuf::from("app.db")])
    );
  }

  /// A push sends what the scan hashed, read again: a file that
  /// changed since (or went) is not sent this pass, the next one
  /// planning it anew. A new one stays local through the prune
  /// that follows; an edit of a file Cicada has waits. Nothing is
  /// sent either way (no Core answers here).
  #[test]
  fn files_changed_since_the_scan_wait_for_the_next_pass() {
    let options = super::super::test_support::options(PathBuf::from(
      "/nonexistent",
    ));
    let remote = RemoteTree {
      root_inode: 1,
      nodes: HashMap::from([(
        PathBuf::from("text.txt"),
        remote(super::super::test_support::file(0o644, "v1"), 2),
      )]),
    };
    let scanned = super::super::Node::file(0o644, b"v1".to_vec());
    let ops = || {
      vec![
        Op::Create {
          rel: PathBuf::from("new.txt"),
          node: scanned.clone(),
        },
        Op::UpdateData {
          rel: PathBuf::from("text.txt"),
          id: cicada_client::entities::node::NodeId("id-2".into()),
          digest: scanned.digest,
          size: scanned.size,
        },
      ]
    };
    let changed = |_: &Path| {
      Ok(Some(FileRead::Read {
        perm: 0o644,
        data: b"v2".to_vec(),
      }))
    };
    let gone = |_: &Path| Ok(None);
    let grown = |_: &Path| {
      Ok(Some(FileRead::TooLarge {
        perm: 0o644,
        size: u64::MAX,
      }))
    };
    let readers: [ReadLocal; 3] = [&changed, &gone, &grown];
    for read in readers {
      let outcome = execute(&options, &remote, ops(), read).unwrap();
      assert!(!outcome.pushed);
      assert_eq!(
        outcome.left_local,
        HashSet::from([PathBuf::from("new.txt")])
      );
    }
  }

  #[test]
  fn parents_resolve_from_remote_then_created() {
    let remote = RemoteTree {
      root_inode: 57,
      nodes: HashMap::from([(
        PathBuf::from("conf"),
        remote(folder(), 60),
      )]),
    };
    let created = HashMap::from([(PathBuf::from("new"), 61)]);
    let parent =
      |rel: &str| resolve_parent(Path::new(rel), &remote, &created);

    // Top level: the mount's root folder (a path= mount's folder,
    // not the filesystem root).
    assert_eq!(parent("a.yaml").unwrap(), 57);
    assert_eq!(parent("conf/a.yaml").unwrap(), 60);
    assert_eq!(parent("new/a.yaml").unwrap(), 61);
    let e = parent("gone/a.yaml").unwrap_err();
    assert!(
      format!("{e:#}").contains("parent folder is unknown"),
      "{e:#}"
    );
  }
}
