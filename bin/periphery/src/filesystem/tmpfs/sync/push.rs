//! Executing a plan against Cicada: the push side of an rw sync.

use std::{
  collections::{HashMap, HashSet},
  path::{Path, PathBuf},
};

use anyhow::Context as _;
use cicada_client::{
  MAX_HTTP_BODY_BYTES,
  api::write::{CreateNode, DeleteNode, UpdateNode, UpdateNodeData},
  entities::node::NodeKind,
  ws::MAX_MESSAGE_BYTES,
};
use serde::Serialize;

use super::{RemoteTree, plan::Op};
use crate::options::{FilesystemMountOptions, Transport};

/// Room kept in a websocket message for the envelope around a
/// request's params: the device frame (`{"msg":"Write","body":..}`),
/// the request id, the `{"type":..,"params":..}` wrapper and the
/// W3C traceparent. A few hundred bytes in practice.
const FRAME_OVERHEAD: usize = 4096;

/// Room kept in an http request body for the `{"type":..,"params":..}`
/// wrapper around a request's params: 21 bytes plus the request's
/// name.
const HTTP_ENVELOPE_OVERHEAD: usize = 256;

/// The largest serialized request a push over `transport` sends:
/// one websocket message ([MAX_MESSAGE_BYTES], Core applies the
/// same cap at the upgrade), or one http body (Core reads at most
/// [MAX_HTTP_BODY_BYTES] of it, before the signature is verified),
/// envelope included.
fn request_limit(transport: Transport) -> usize {
  match transport {
    Transport::Ws => MAX_MESSAGE_BYTES - FRAME_OVERHEAD,
    Transport::Http => MAX_HTTP_BODY_BYTES - HTTP_ENVELOPE_OVERHEAD,
  }
}

/// Whether the request fits in one request over the transport
/// ([request_limit]). Over the websocket an oversized frame is not
/// just a failed request, it can take the whole connection down,
/// and with it every mount's sync; over http Core refuses the body
/// (413) before anything is handled. Either way it would fail again
/// on every retry, failing the whole pass. So the file is left
/// where it is — local, unpushed — with a warning naming it, and
/// the rest of the plan goes through.
fn fits_in_one_request(
  transport: Transport,
  rel: &Path,
  request: &impl Serialize,
) -> bool {
  let hint = match transport {
    Transport::Ws => "",
    Transport::Http => {
      " | Core reads at most 2 MiB of an http request, the websocket transport carries up to 64 MiB"
    }
  };
  fits_within(rel, request, request_limit(transport), hint)
}

/// Whether `request` serializes to at most `limit` bytes, warning
/// with the file's `rel` path (and `hint`) when it does not.
fn fits_within(
  rel: &Path,
  request: &impl Serialize,
  limit: usize,
  hint: &str,
) -> bool {
  let len = serialized_len(request);
  if len <= limit {
    return true;
  }
  warn!(
    "Not pushing {rel:?} to Cicada: it serializes to {len} bytes, over the {limit} byte limit of a single Core request | the file stays on this device only{hint}"
  );
  false
}

/// A push refused as too large over http: the body was refused
/// (413) before anything was handled — by a proxy in front of Core
/// with a lower limit than [request_limit] knows about. Left local
/// with a warning like an oversized request ([fits_in_one_request]),
/// rather than failing the pass on every retry. Over the websocket a
/// 413 is Core refusing to send the response of a write it made, a
/// failure of its own.
fn refused_as_too_large(
  transport: Transport,
  rel: &Path,
  e: &anyhow::Error,
) -> bool {
  if transport != Transport::Http || !crate::api::too_large(e) {
    return false;
  }
  warn!(
    "Not pushing {rel:?} to Cicada: the request body was refused as too large (413, a proxy in front of Core with a lower body limit) | the file stays on this device only | {e:#}"
  );
  true
}

/// The contents of the file at `rel` as text: Cicada stores files
/// as UTF-8. Anything else (a database, a compiled file the app
/// writes into the mount) is left where it is — local, unpushed —
/// with a warning naming it, like an oversized file
/// ([fits_in_one_request]): pushed, it would fail again on every
/// retry, failing the whole pass, the pull included.
fn text(rel: &Path, data: Vec<u8>) -> Option<String> {
  match String::from_utf8(data) {
    Ok(text) => Some(text),
    Err(e) => {
      warn!(
        "Not pushing {rel:?} to Cicada: its contents are not UTF-8 text ({}), which Cicada cannot store | the file stays on this device only",
        e.utf8_error()
      );
      None
    }
  }
}

/// The size of `request` as JSON, which is what goes over the
/// wire: escaping can make it several times the raw contents (a
/// `"` is two bytes, a control character six).
fn serialized_len(request: &impl Serialize) -> usize {
  /// Sink that only counts the serialized bytes: measuring must
  /// not allocate a second copy of a large file's contents.
  struct Counter(usize);
  impl std::io::Write for Counter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      self.0 += buf.len();
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }
  let mut counter = Counter(0);
  // Unreachable: api requests always serialize. Measured as
  // empty, the request goes out and fails at Core if at all.
  if serde_json::to_writer(&mut counter, request).is_err() {
    return 0;
  }
  counter.0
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
  /// The new local files the push left where they are, unpushed
  /// (too large for one request, or contents Cicada cannot store).
  /// Not in Cicada, they must survive the prune that follows: they
  /// stay on this device only, and are tried (and warned about)
  /// again on every pass.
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
) -> anyhow::Result<PushOutcome> {
  let mut outcome = PushOutcome::default();
  // Inodes of folders created in this pass,
  // so their children can be created under them.
  let mut created = HashMap::<PathBuf, u64>::new();

  for op in ops {
    match op {
      Op::Create { rel, node } => {
        let parent = resolve_parent(&rel, remote, &created)?;
        let data = match node.kind {
          NodeKind::Folder => None,
          NodeKind::File => match text(&rel, node.data) {
            Some(text) => Some(text),
            None => {
              outcome.left_local.insert(rel);
              continue;
            }
          },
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
        if !fits_in_one_request(options.transport, &rel, &request) {
          outcome.left_local.insert(rel);
          continue;
        }
        info!("Creating {rel:?} in Cicada");
        let entity = match crate::api(options.transport)
          .write(request)
        {
          Ok(entity) => entity,
          Err(e)
            if refused_as_too_large(options.transport, &rel, &e) =>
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
      Op::UpdateData { rel, id, data } => {
        let Some(data) = text(&rel, data) else {
          continue;
        };
        let request = UpdateNodeData {
          id,
          data,
          interpolated: options.interpolated,
          environments: options.environments.clone(),
          ..Default::default()
        };
        if !fits_in_one_request(options.transport, &rel, &request) {
          continue;
        }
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

  fn update(data: &str) -> UpdateNodeData {
    UpdateNodeData {
      id: cicada_client::entities::node::NodeId("id".into()),
      data: data.into(),
      ..Default::default()
    }
  }

  #[test]
  fn requests_are_measured_as_serialized() {
    let n = 10_000;
    let plain = serialized_len(&update(&"a".repeat(n)));
    // Plain ASCII: the contents plus the request's other fields.
    assert!(plain >= n && plain < n + 256, "{plain}");
    // Every '"' escapes to two bytes, so the raw length would
    // undercount by half.
    let quotes = serialized_len(&update(&"\"".repeat(n)));
    assert!(quotes >= 2 * n, "{quotes}");
    assert_eq!(quotes - plain, n);
  }

  #[test]
  fn the_limit_is_on_the_serialized_request() {
    let rel = Path::new("config.yaml");
    let request = update("contents");
    let len = serialized_len(&request);
    assert!(fits_within(rel, &request, len, ""));
    assert!(!fits_within(rel, &request, len - 1, ""));

    // Same raw length, under the limit: the escaped payload is
    // refused, the plain one passes.
    let limit = 1_000;
    let raw = 600;
    assert!(fits_within(rel, &update(&"a".repeat(raw)), limit, ""));
    assert!(!fits_within(rel, &update(&"\"".repeat(raw)), limit, ""));
  }

  /// Over http a push has to fit Core's body limit (it is read
  /// before the signature is verified, 413 above it), the envelope
  /// included; the websocket carries far more.
  #[test]
  fn the_limit_depends_on_the_transport() {
    let rel = Path::new("big.bin");
    assert!(request_limit(Transport::Http) < MAX_HTTP_BODY_BYTES);
    assert!(request_limit(Transport::Ws) < MAX_MESSAGE_BYTES);
    // ~2.1 MB of contents: fine over the websocket, left local
    // over http.
    let request = update(&"a".repeat(2_100_000));
    assert!(fits_in_one_request(Transport::Ws, rel, &request));
    assert!(!fits_in_one_request(Transport::Http, rel, &request));
    // The whole http body, as the client sends it, stays within
    // the limit for a request just under it.
    let limit = request_limit(Transport::Http);
    let overhead = serialized_len(&update(""));
    let request = update(&"a".repeat(limit - overhead));
    assert!(fits_in_one_request(Transport::Http, rel, &request));
    let body = serde_json::to_vec(&serde_json::json!({
      "type": "UpdateNodeData",
      "params": request,
    }))
    .unwrap();
    assert!(body.len() <= MAX_HTTP_BODY_BYTES, "{}", body.len());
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
    let ops = vec![
      Op::Create {
        rel: PathBuf::from("app.db"),
        node: super::super::Node::file(0o644, vec![0xff, 0xfe]),
      },
      Op::UpdateData {
        rel: PathBuf::from("text.txt"),
        id: cicada_client::entities::node::NodeId("id-2".into()),
        data: vec![0xff],
      },
    ];
    let outcome = execute(&options, &remote, ops).unwrap();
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
