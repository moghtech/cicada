use axum::http::StatusCode;
use cicada_client::{
  api::{
    read::FindNode,
    write::{
      BatchDeleteNodes, BatchRestoreNodes, CopyNode, CreateNode,
      DeleteNode, MoveNode, RestoreNode, RotateNodeEnvelopeKey,
      UpdateNode, UpdateNodeData, UpdateNodeDataBytes,
    },
  },
  entities::{
    CheckpointingMode, EncryptedData,
    capability::Capability,
    checkpoint::CheckpointTarget,
    encryption_key::EncryptionKeyId,
    filesystem::{FilesystemId, FilesystemRecord},
    node::{NodeEntity, NodeId, NodeKind, NodeListItem},
    typeid::ResourceId as _,
  },
};
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::Context as _;
use mogh_error::{AddStatusCode, AddStatusCodeError as _};
use mogh_resolver::Resolve;

/// The largest file the byte-offset write path will materialize.
/// A client controlled offset would otherwise drive an unbounded
/// zero-fill allocation.
const MAX_FILE_BYTES: usize = 256 * 1024 * 1024;

/// How many times a byte write reads, splices and writes the file
/// before giving up (409) when other writes keep landing on it in
/// between, see [UpdateNodeDataBytes].
const BYTE_WRITE_ATTEMPTS: usize = 5;

use crate::{
  api::{
    requirement::node_update,
    write::{
      KeyedContainer, WriteArgs,
      checkpoint::{
        checked_retention, checked_retention_update,
        created_retention_removes, retention_refused,
        retention_removes,
      },
      container_write_key, in_request_order, restore_all_in_tx,
    },
  },
  db::{
    query::{
      self,
      checkpoint::CreateCheckpointQuery,
      node::{CreateNodeData, CreateNodeQuery},
    },
    records::NodeRecord,
    sql::{Page, new_id},
  },
  encryption::{
    Interpolation, decrypt_data, decrypt_node, decrypt_nodes_lossy,
    encrypt_checkpoint, encrypt_data, rotate_envelope_key,
    usable_encryption_key,
  },
  filesystem_providers::ensure_filesystem_not_managed,
  names::{ensure_node_path_len, refuse_nul_in, validate_node_name},
  permission::{
    Access, client_interpolation_with, delete_mode_by, denied,
    denied_any,
  },
};

/// Only files hold data: a folder given contents would serve them
/// through GetNode while every listing (and the audit trail, which
/// does not record folder reads) treats it as a folder.
fn ensure_file(kind: NodeKind) -> mogh_error::Result<()> {
  match kind {
    NodeKind::File => Ok(()),
    NodeKind::Folder => Err(
      mogh_error::anyhow::anyhow!(
        "Node is a folder: only files hold data"
      )
      .status_code(StatusCode::BAD_REQUEST),
    ),
  }
}

/// The largest node `perm`: a file mode is the permission bits and
/// setuid / setgid / sticky. A higher value names no mode bit a
/// device could apply (decision D25), so it is refused rather than
/// stored for every device to mask its own way. The database holds
/// the same range (`nodes_perm_range`).
pub(crate) const MAX_PERM: u16 = 0o7777;

/// Refuses a node `perm` above [MAX_PERM] (400), the value named
/// in octal.
pub(crate) fn validate_perm(
  perm: Option<u16>,
) -> mogh_error::Result<()> {
  match perm {
    Some(perm) if perm > MAX_PERM => Err(
      mogh_error::anyhow::anyhow!(
        "Invalid perm {perm:#o}: a file mode is at most {MAX_PERM:#o}"
      )
      .status_code(StatusCode::BAD_REQUEST),
    ),
    _ => Ok(()),
  }
}

/// A file's current contents for a write that needs them (a byte
/// write's splice, a copy, a folder sync's diff), decrypted under
/// the node's key. A key awaiting initialization is a 409 saying
/// the contents cannot be `action` until the key is initialized,
/// like the strict reads: the contents are unknown then, never an
/// empty file (which a write would store over them), nor a 500.
pub(super) async fn file_contents(
  encryption_key: &EncryptionKeyId,
  data: EncryptedData,
  node: &NodeId,
  name: &str,
  action: &str,
) -> mogh_error::Result<Zeroizing<Vec<u8>>> {
  decrypt_data(&encryption_key.0, data, &node.0)
    .await?
    .with_context(|| {
      format!(
        "The encryption key for file '{name}' is not initialized, \
        so its contents cannot be {action}. Initialize the key and \
        try again."
      )
    })
    .status_code(StatusCode::CONFLICT)
}

/// The key a file write encrypts under when the node does not
/// already have one: the filesystem-wide key (see
/// [container_write_key]).
pub(super) async fn filesystem_write_key(
  filesystem: &FilesystemRecord,
) -> mogh_error::Result<EncryptionKeyId> {
  container_write_key(KeyedContainer::Filesystem(filesystem)).await
}

/// Whether a file write checkpoints the contents it writes: an
/// explicit `checkpoint` on the request wins, else the node's own
/// checkpointing `mode`, `Inherit` taking the `filesystem`'s. The
/// one rule of every file write (the creates, the data writes, a
/// copy, the folder sync), so none drifts from it.
pub(super) fn checkpoints(
  explicit: Option<bool>,
  mode: CheckpointingMode,
  filesystem: CheckpointingMode,
) -> bool {
  explicit.unwrap_or_else(|| mode.maybe_inherit(filesystem).enabled())
}

/// The name and description of the checkpoint a file write records.
#[derive(Default)]
pub(super) struct CheckpointLabel {
  pub name: Option<String>,
  pub description: Option<String>,
}

/// A file write's contents as stored: `bytes` encrypted under
/// `encryption_key`, bound to the node `id` (the envelope's
/// associated data), and when the write checkpoints (`checkpoint`,
/// see [checkpoints]) the checkpoint recording them, encrypted on
/// its own (see [encrypt_checkpoint]). The label is the request's
/// `checkpoint_name` / `checkpoint_description` where it sends one:
/// a NUL in it is refused (400) before anything is written.
pub(super) async fn file_data(
  id: &NodeId,
  encryption_key: &EncryptionKeyId,
  bytes: &[u8],
  checkpoint: Option<CheckpointLabel>,
) -> mogh_error::Result<(EncryptedData, Option<CreateCheckpointQuery>)>
{
  if let Some(label) = &checkpoint {
    refuse_nul_in("checkpoint_name", label.name.as_deref())?;
    refuse_nul_in(
      "checkpoint_description",
      label.description.as_deref(),
    )?;
  }
  let data = encrypt_data(&encryption_key.0, bytes, &id.0).await?;
  let checkpoint = match checkpoint {
    Some(CheckpointLabel { name, description }) => Some(
      encrypt_checkpoint(
        CheckpointTarget::Node(id.clone()),
        name,
        description,
        encryption_key.clone(),
        bytes,
      )
      .await?,
    ),
    None => None,
  };
  Ok((data, checkpoint))
}

/// The checks every node write runs on the filesystem it writes
/// (shared, so no write can forget one): the client holds
/// `capability` somewhere in the filesystem, whole or on a path
/// inside it (403: a filesystem it reaches nothing in is the same
/// 403 whether or not it exists; the write's own path is checked
/// once known, see [Access::ensure_path] / [Access::ensure_tree]),
/// and with `managed_guard`, it is not sourced from a filesystem
/// provider (400: its tree changes only through the sync).
pub(super) async fn ensure_writable_filesystem(
  access: &Access,
  capability: Capability,
  filesystem: &FilesystemId,
  managed_guard: bool,
) -> mogh_error::Result<()> {
  access.ensure_touches(capability, filesystem)?;
  if managed_guard {
    ensure_filesystem_not_managed(filesystem).await?;
  }
  Ok(())
}

/// `name` under the folder at `parent` (`""` for the root).
fn joined(parent: &str, name: &str) -> String {
  if parent.is_empty() {
    name.to_string()
  } else {
    format!("{parent}/{name}")
  }
}

/// The path of the folder `parent` of `filesystem` a write puts a
/// node in (`""` for the root), refusing a parent of no node before
/// anything is checked on its path: read as the root's path, its
/// new node would be checked as if it sat at the root, and a holder
/// of a root-level entry could tell a missing parent (the write's
/// own 404) from one outside its entries (403). A client holding
/// `file:create` on the filesystem whole sees every name in it and
/// gets the 404; one holding path entries alone gets the 403 of a
/// parent outside them, as the lookups by inode answer it (see
/// api::read::node). Whether the parent is an active folder is the
/// write's to check, under its locks.
async fn parent_path(
  access: &Access,
  filesystem: &FilesystemId,
  parent: u64,
) -> mogh_error::Result<String> {
  match query::node::find_node_path(filesystem, parent).await? {
    Some(path) => Ok(path),
    None if access.allows(Capability::FileCreate, filesystem) => Err(
      mogh_error::anyhow::anyhow!(
        "Destination folder (inode {parent}) not found on the \
        filesystem"
      )
      .status_code(StatusCode::NOT_FOUND),
    ),
    None => Err(denied(Capability::FileCreate)),
  }
}

/// The folder of the node at `path` (`""` for a child of the root).
fn parent_of(path: &str) -> &str {
  path
    .rsplit_once('/')
    .map(|(parent, _)| parent)
    .unwrap_or("")
}

/// Whether the node is a folder: changing it changes everything
/// below it (see [Access::allows_tree]).
fn is_folder(kind: NodeKind) -> bool {
  matches!(kind, NodeKind::Folder)
}

/// 400 unless the node `inode` of `filesystem` landing at `landed`
/// stays within the path limit, a folder with its active subtree
/// (its deepest path, one query): see [ensure_node_path_len].
async fn ensure_landing_len(
  filesystem: &FilesystemId,
  inode: u64,
  folder: bool,
  landed: &str,
) -> mogh_error::Result<()> {
  let below = if folder {
    query::node::deepest_below(filesystem, inode).await?
  } else {
    0
  };
  ensure_node_path_len(landed, below)
}

/// When a node write is refused on a filesystem sourced from a
/// filesystem provider (see [ensure_writable_filesystem]).
#[derive(Clone, Copy)]
enum ManagedGuard {
  Always,
  /// Unless the node is archived: purging an archived node never
  /// touches the active tree, so it stays allowed on a managed
  /// filesystem (converting a filesystem to a source archives its
  /// local nodes, which must remain deletable).
  UnlessArchived,
  /// Writes leaving the synced tree alone (per-node modes).
  Never,
}

/// The node a write addresses by id, with its path, once the client
/// holds one of `capabilities` somewhere in its filesystem
/// ([ensure_writable_filesystem], with the managed guard `guard`
/// asks for). The write checks its capabilities on the path next
/// ([Access::ensure_path] / [Access::ensure_tree]), and re-checks
/// under its lock that the node is still on that filesystem.
async fn writable_node(
  access: &Access,
  capabilities: &[Capability],
  id: NodeId,
  guard: ManagedGuard,
) -> mogh_error::Result<(NodeListItem, String)> {
  // Before the lookup: a client holding none of them anywhere gets
  // 403, never a 404 telling the ids apart.
  access.require_any(capabilities)?;
  let node = query::node::get_node_list_item(id).await?;
  let managed_guard = match guard {
    ManagedGuard::Always => true,
    ManagedGuard::UnlessArchived => node.archived.is_none(),
    ManagedGuard::Never => false,
  };
  if !capabilities
    .iter()
    .any(|capability| access.touches(*capability, &node.filesystem))
  {
    return Err(denied_any(capabilities));
  }
  let path =
    query::node::node_path(&node.filesystem, node.inode).await?;
  if managed_guard {
    ensure_filesystem_not_managed(&node.filesystem).await?;
  }
  Ok((node, path))
}

/// A write's answer: the node with its contents when the client
/// holds `file:read` on it (at `path`), else without them (`data`
/// null). Writing a file does not grant reading it.
///
/// Never an error: the write committed, and its audit row and
/// change events follow the result. Contents that cannot be served
/// as asked (an interpolation naming a secret the environments do
/// not hold, a mapping's provider down, a referenced secret's key
/// awaiting initialization) leave the answer without them, like a
/// file whose own key awaits initialization ([decrypt_node]). As an
/// error, the committed write went unannounced to the devices, was
/// recorded as failed, and a client retrying it wrote it again.
async fn served_node(
  access: &Access,
  mut node: NodeRecord,
  path: &str,
  interpolation: &Interpolation,
) -> NodeEntity {
  if !access.allows_path(Capability::FileRead, &node.filesystem, path)
  {
    return node.into_entity(None);
  }
  // Kept without the ciphertext, to answer with if the decrypt
  // fails.
  let data = node.data.take();
  let bare = node.clone();
  node.data = data;
  match decrypt_node(node, interpolation).await {
    Ok(entity) => entity,
    Err(e) => {
      // The outermost message only: the causes of a failed
      // interpolation quote the file's placeholders.
      warn!(
        node = bare.id.0,
        status = %e.status,
        "Node write committed, answered without its contents: {}",
        e.error
      );
      bare.into_entity(None)
    }
  }
}

/// The paths of the nodes a write answers with, by id. A deleted
/// subtree's rows are gone, so each path is built from the answer
/// itself (a subtree is answered whole) up to its topmost node, and
/// from there from the parent that stays, looked up once per
/// subtree.
async fn result_paths(
  nodes: &[NodeRecord],
) -> mogh_error::Result<std::collections::HashMap<String, String>> {
  let by_inode = nodes
    .iter()
    .map(|node| ((node.filesystem.0.as_str(), node.inode), node))
    .collect::<std::collections::HashMap<_, _>>();
  let mut bases =
    std::collections::HashMap::<(String, u64), String>::new();
  let mut paths = std::collections::HashMap::new();
  for node in nodes {
    let mut segments = vec![node.name.as_str()];
    let mut parent = node.parent;
    let mut depth = 0;
    while parent != 1 && depth <= nodes.len() {
      let Some(ancestor) =
        by_inode.get(&(node.filesystem.0.as_str(), parent))
      else {
        break;
      };
      segments.push(ancestor.name.as_str());
      parent = ancestor.parent;
      depth += 1;
    }
    segments.reverse();
    let within = segments.join("/");
    let path = if parent == 1 {
      within
    } else {
      let key = (node.filesystem.0.clone(), parent);
      let base = match bases.get(&key) {
        Some(base) => base.clone(),
        None => {
          let base =
            query::node::node_path(&node.filesystem, parent).await?;
          bases.insert(key, base.clone());
          base
        }
      };
      joined(&base, &within)
    };
    paths.insert(node.id.0.clone(), path);
  }
  Ok(paths)
}

/// [served_node] for the answers listing nodes (a delete or a
/// restore, which committed), each node by its path
/// ([result_paths]). The contents decrypt in one batch
/// ([decrypt_nodes_lossy], which leaves out a node it cannot serve
/// and logs why). Such a node is still answered, without its
/// contents, as [served_node] answers one: the answer lists every
/// node the write touched.
async fn served_nodes_lossy(
  access: &Access,
  nodes: Vec<NodeRecord>,
  interpolation: &Interpolation,
) -> mogh_error::Result<Vec<NodeEntity>> {
  let paths = result_paths(&nodes).await?;
  let (readable, unreadable): (Vec<_>, Vec<_>) =
    nodes.into_iter().partition(|node| {
      paths.get(&node.id.0).is_some_and(|path| {
        access.allows_path(
          Capability::FileRead,
          &node.filesystem,
          path,
        )
      })
    });
  // Each readable node kept without its ciphertext (no copy of a
  // file's contents), in order, to answer with if it is left out.
  let mut bare = Vec::with_capacity(readable.len());
  let readable = readable
    .into_iter()
    .map(|mut node| {
      let data = node.data.take();
      bare.push(node.clone());
      node.data = data;
      node
    })
    .collect();
  // The batch keeps the order and only leaves nodes out.
  let mut decrypted = decrypt_nodes_lossy(readable, interpolation)
    .await
    .into_iter()
    .peekable();
  let mut served = bare
    .into_iter()
    .map(|node| {
      match decrypted.next_if(|entity| entity.id.0 == node.id.0) {
        Some(entity) => entity,
        None => node.into_entity(None),
      }
    })
    .collect::<Vec<_>>();
  served.extend(
    unreadable.into_iter().map(|node| node.into_entity(None)),
  );
  Ok(served)
}

/// Where [permitted_nodes] checks a batch's capabilities.
#[derive(Clone, Copy)]
enum BatchGate {
  /// On each node's path (and for a folder everything below it):
  /// the write leaves the node where it is.
  Path,
  /// Somewhere in each node's filesystem, like [writable_node]: the
  /// write decides the node's path under its lock and checks its
  /// capability there (a restore, see
  /// [RestoreLanding](query::node::RestoreLanding)).
  Filesystem,
}

/// [writable_node] for a batch (BatchDeleteNodes / BatchRestoreNodes),
/// request order kept: the batch's nodes and their paths read in
/// one query each, and the managed guard checked once per
/// filesystem. Nodes the client lacks every `capability` on (where
/// `gate` says) are dropped (the batch rule: only permission
/// failures are skipped); an unknown id (404) or a managed
/// filesystem (400) fails the batch, as the single request would.
async fn permitted_nodes(
  access: &Access,
  capabilities: &[Capability],
  ids: Vec<NodeId>,
  gate: BatchGate,
  guard: ManagedGuard,
) -> mogh_error::Result<Vec<(NodeListItem, String)>> {
  // The batch's gate first: a client holding none of them anywhere
  // gets 403, before any lookup.
  access.require_any(capabilities)?;
  let ids = crate::db::sql::ids_uuid(&ids)?;
  let found = query::node::list_node_list_items(&ids)
    .await?
    .into_iter()
    .map(|node| Ok((crate::db::sql::id_uuid(&node.id)?, node)))
    .collect::<mogh_error::Result<std::collections::HashMap<_, _>>>(
    )?;
  let paths = query::node::node_paths(&ids).await?;
  let mut permitted = Vec::with_capacity(ids.len());
  for id in ids {
    let node = found
      .get(&id)
      .context("No node found with given ID")
      .status_code(StatusCode::NOT_FOUND)?;
    let path = paths.get(&id).cloned().unwrap_or_default();
    if capabilities.iter().any(|capability| match gate {
      BatchGate::Path => access.allows_tree(
        *capability,
        &node.filesystem,
        &path,
        is_folder(node.kind),
      ),
      BatchGate::Filesystem => {
        access.touches(*capability, &node.filesystem)
      }
    }) {
      permitted.push((node.clone(), path));
    } else {
      // The batch leaves it out: its record says why.
      crate::audit::refused_uuid_in_batch(id);
    }
  }
  let mut checked = std::collections::HashSet::new();
  for (node, _) in &permitted {
    let managed_guard = match guard {
      ManagedGuard::Always => true,
      ManagedGuard::UnlessArchived => node.archived.is_none(),
      ManagedGuard::Never => false,
    };
    if managed_guard && checked.insert(node.filesystem.0.clone()) {
      ensure_filesystem_not_managed(&node.filesystem).await?;
    }
  }
  Ok(permitted)
}

impl Resolve<WriteArgs> for CreateNode {
  #[instrument(
    "CreateNode",
    skip_all,
    fields(
      operator = %client,
      filesystem = super::span::id(&self.filesystem),
      parent = self.parent,
      node = super::span::text(&self.name),
      kind = ?self.kind,
      perm = self.perm,
      checkpointing = ?self.checkpointing,
      interpolation = ?self.interpolation,
      checkpoint = self.checkpoint,
      checkpoint_name = super::span::opt_text(&self.checkpoint_name),
      interpolated = self.interpolated,
      environments = super::span::joined(&self.environments),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    ensure_writable_filesystem(
      &access,
      Capability::FileCreate,
      &self.filesystem,
      true,
    )
    .await?;
    self.name = validate_node_name(&self.name)?;
    validate_perm(self.perm)?;
    checked_retention(self.checkpoint_retention)?;
    // `file:create` covering the new node's path: the filesystem,
    // or a folder entry on the parent or above it.
    let path = joined(
      &parent_path(&access, &self.filesystem, self.parent).await?,
      &self.name,
    );
    access.ensure_path(
      Capability::FileCreate,
      &self.filesystem,
      &path,
    )?;
    ensure_node_path_len(&path, 0)?;
    // A finite retention removes checkpoints where the node lands: a
    // file's, or a folder's files' below it (see retention_removes).
    if created_retention_removes(self.checkpoint_retention)
      && !access.allows_tree(
        Capability::CheckpointDelete,
        &self.filesystem,
        &path,
        is_folder(self.kind),
      )
    {
      return Err(retention_refused(&retention_place(is_folder(
        self.kind,
      ))));
    }

    // Validated before the create. The response settings must not
    // fail a request whose write already committed (the audit
    // record and change events follow the result).
    let interpolation = client_interpolation_with(
      &access,
      self.interpolated,
      std::mem::take(&mut self.environments),
    )
    .await?;
    let body = CreateNodeQuery {
      filesystem: self.filesystem,
      parent: self.parent,
      name: self.name,
      perm: self.perm,
      kind: self.kind,
      checkpointing: self.checkpointing,
      checkpoint_retention: self.checkpoint_retention,
      interpolation: self.interpolation,
    };
    let node = match body.kind {
      NodeKind::Folder => query::node::create_node(body).await?,
      NodeKind::File => {
        // Resolve and load the filesystem's encryption key before
        // inserting, so a missing or unusable key (uninitialized
        // Memory key, unreachable KMS) cannot leave behind a file
        // without data.
        let filesystem = query::filesystem::get_filesystem(
          body.filesystem.0.clone(),
        )
        .await?;
        let encryption_key =
          filesystem_write_key(&filesystem).await?;
        crate::encryption::usable_encryption_key(&encryption_key.0)
          .await?;

        // The contents go in with the row (see
        // query::node::create_file_node): the id is generated up
        // front, as the data's associated data.
        let id = NodeId::from_u128(new_id().as_u128());
        let plaintext = self.data.unwrap_or_default();
        let size = plaintext.len() as u64;
        // By default the new node's own checkpointing mode decides,
        // `Inherit` taking the filesystem's, like UpdateNodeData. The
        // checkpoint is named only when the request names it: a
        // named checkpoint is kept beyond the retention, so a name
        // Cicada made up would keep every file's first contents
        // forever.
        let checkpoint = checkpoints(
          self.checkpoint,
          body.checkpointing.unwrap_or(CheckpointingMode::Inherit),
          filesystem.checkpointing,
        )
        .then_some(CheckpointLabel {
          name: self.checkpoint_name,
          description: self.checkpoint_description,
        });
        let (data, checkpoint) = file_data(
          &id,
          &encryption_key,
          plaintext.as_bytes(),
          checkpoint,
        )
        .await?;

        query::node::create_file_node(
          body,
          CreateNodeData {
            id,
            encryption_key,
            data,
            size,
            checkpoint,
            synced_oid: None,
          },
        )
        .await?
      }
    };
    Ok(served_node(&access, node, &path, &interpolation).await)
  }
}

//

impl Resolve<WriteArgs> for UpdateNode {
  #[instrument(
    "UpdateNode",
    skip_all,
    fields(
      operator = %client,
      node = super::span::id(&self.id),
      parent = self.parent,
      name = super::span::opt_text(&self.name),
      perm = self.perm,
      checkpointing = ?self.checkpointing,
      checkpoint_retention = self.checkpoint_retention,
      clear_checkpoint_retention = self.clear_checkpoint_retention,
      interpolation = ?self.interpolation,
      interpolated = self.interpolated,
      environments = super::span::joined(&self.environments),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let retention = checked_retention_update(
      self.checkpoint_retention,
      self.clear_checkpoint_retention,
    )?;
    // Renames, reparenting and perm changes conflict with the
    // synced tree; the per-node modes stay editable.
    let guard = if self.name.is_some()
      || self.perm.is_some()
      || self.parent.is_some()
    {
      ManagedGuard::Always
    } else {
      ManagedGuard::Never
    };
    // A rename takes `file:rename`, a move to another folder
    // `file:move`, the other fields `file:update`: the request opens
    // with one (see node_update) and takes each part it sets.
    let access = Access::of(client).await?;
    let (node, path) = writable_node(
      &access,
      &node_update(&self),
      self.id.clone(),
      guard,
    )
    .await?;
    // A name or a parent sent unchanged is no rename or move. A
    // name equal to the stored one is not validated either: a node
    // named before a name rule (a control character, say) keeps its
    // name through a move or a settings edit re-sending it.
    if let Some(name) = &self.name
      && *name != node.name
    {
      self.name = Some(validate_node_name(name)?);
    }
    let folder = is_folder(node.kind);
    let renamed =
      self.name.as_ref().is_some_and(|name| *name != node.name);
    let moved =
      self.parent.is_some_and(|parent| parent != node.parent);
    if self.perm.is_some()
      || self.checkpointing.is_some()
      || retention
      || self.interpolation.is_some()
    {
      access.ensure_path(
        Capability::FileUpdate,
        &node.filesystem,
        &path,
      )?;
    }
    // A rename or a move changes the path of the node and everything
    // below it, and hands them to the holders of the path they land
    // at: it takes its capability and `file:read` on all of them, and
    // `file:create` on all of them at the new path (a folder lands
    // with its subtree, as the source side is checked: an entry
    // naming the landing folder alone, without `/*`, lets its holder
    // create that folder empty and nothing below it).
    let mut landed = path.clone();
    if renamed || moved {
      if renamed {
        access.ensure_tree(
          Capability::FileRename,
          &node.filesystem,
          &path,
          folder,
        )?;
      }
      if moved {
        access.ensure_tree(
          Capability::FileMove,
          &node.filesystem,
          &path,
          folder,
        )?;
      }
      access.ensure_tree(
        Capability::FileRead,
        &node.filesystem,
        &path,
        folder,
      )?;
      let parent = match self.parent.filter(|_| moved) {
        Some(parent) => {
          parent_path(&access, &node.filesystem, parent).await?
        }
        None => parent_of(&path).to_string(),
      };
      landed =
        joined(&parent, self.name.as_deref().unwrap_or(&node.name));
      access.ensure_tree(
        Capability::FileCreate,
        &node.filesystem,
        &landed,
        folder,
      )?;
      ensure_landing_len(
        &node.filesystem,
        node.inode,
        folder,
        &landed,
      )
      .await?;
    }
    // A finite retention, or a clear, removes checkpoints where the
    // node ends up: a file's, or a folder's files' below it (see
    // retention_removes).
    if retention_removes(
      node.checkpoint_retention,
      self.checkpoint_retention,
      self.clear_checkpoint_retention,
    ) && !access.allows_tree(
      Capability::CheckpointDelete,
      &node.filesystem,
      &landed,
      folder,
    ) {
      return Err(retention_refused(&retention_place(folder)));
    }
    // Archived (or on an archived filesystem): restore it first.
    query::node::ensure_writable(
      &node.name,
      node.archived.is_some(),
      &node.filesystem,
    )
    .await?;
    validate_perm(self.perm)?;
    let interpolation = client_interpolation_with(
      &access,
      self.interpolated.unwrap_or_default(),
      std::mem::take(&mut self.environments),
    )
    .await?;
    let node =
      query::node::update_node(self, &node.filesystem).await?;
    Ok(served_node(&access, node, &landed, &interpolation).await)
  }
}

//

impl Resolve<WriteArgs> for UpdateNodeData {
  #[instrument(
    "UpdateNodeData",
    skip_all,
    fields(
      operator = %client,
      node = super::span::id(&self.id),
      checkpoint = self.checkpoint,
      checkpoint_name = super::span::opt_text(&self.checkpoint_name),
      interpolated = self.interpolated,
      environments = super::span::joined(&self.environments),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    let (node, path) = writable_node(
      &access,
      &[Capability::FileUpdate],
      self.id.clone(),
      ManagedGuard::Always,
    )
    .await?;
    access.ensure_path(
      Capability::FileUpdate,
      &node.filesystem,
      &path,
    )?;
    // Archived (or on an archived filesystem): restore it first.
    query::node::ensure_writable(
      &node.name,
      node.archived.is_some(),
      &node.filesystem,
    )
    .await?;
    ensure_file(node.kind)?;
    // Validated before the write. The response settings must not
    // fail a request whose write already committed (the audit
    // record and change events follow the result).
    let interpolation = client_interpolation_with(
      &access,
      self.interpolated,
      self.environments,
    )
    .await?;

    let filesystem =
      query::filesystem::get_filesystem(node.filesystem.0.clone())
        .await?;

    // A node key differing from the filesystem's marks an
    // unfinished filesystem key rotation: the write keeps the
    // node's current key (rotation is the single converger).
    let encryption_key = match node.encryption_key {
      Some(id) => id,
      None => filesystem_write_key(&filesystem).await?,
    };

    let size = self.data.len() as u64;
    let checkpoint = checkpoints(
      self.checkpoint,
      node.checkpointing,
      filesystem.checkpointing,
    )
    .then_some(CheckpointLabel {
      name: self.checkpoint_name,
      description: self.checkpoint_description,
    });
    let (data, checkpoint) = file_data(
      &self.id,
      &encryption_key,
      self.data.as_bytes(),
      checkpoint,
    )
    .await?;

    // Written only while the node is still where this read found
    // it, under the key chosen here (409 otherwise, see
    // update_node_data_checkpointed).
    let node = query::node::update_node_data_checkpointed(
      self.id,
      &filesystem.id,
      encryption_key,
      data,
      size,
      checkpoint,
    )
    .await?;

    Ok(served_node(&access, node, &path, &interpolation).await)
  }
}

//

impl Resolve<WriteArgs> for UpdateNodeDataBytes {
  #[instrument(
    "UpdateNodeDataBytes",
    level = "debug",
    skip_all,
    fields(
      operator = %client,
      filesystem = super::span::id(&self.filesystem),
      inode = self.inode,
      offset = self.offset,
      len = self.data.len(),
      checkpoint = self.checkpoint,
      checkpoint_name = super::span::opt_text(&self.checkpoint_name),
      interpolated = self.interpolated,
      environments = super::span::joined(&self.environments),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // The filesystem is checked before the node is looked up: to a
    // scoped client, a filesystem it may not write is the same 403
    // whether or not it exists (no existence oracle).
    let access = Access::of(client).await?;
    ensure_writable_filesystem(
      &access,
      Capability::FileUpdate,
      &self.filesystem,
      true,
    )
    .await?;
    let find = || {
      query::node::find_node(FindNode {
        filesystem: self.filesystem.clone(),
        inode: Some(self.inode),
        name: None,
        parent: None,
        // Does nothing in this context
        interpolated: false,
        environments: Vec::new(),
      })
    };
    let node = find().await?;
    ensure_file(node.kind)?;
    let path =
      query::node::node_path(&node.filesystem, node.inode).await?;
    access.ensure_path(
      Capability::FileUpdate,
      &node.filesystem,
      &path,
    )?;
    // Validated before the write. The response settings must not
    // fail a request whose write already committed (the audit
    // record and change events follow the result).
    let interpolation = client_interpolation_with(
      &access,
      self.interpolated,
      self.environments,
    )
    .await?;

    let filesystem =
      query::filesystem::get_filesystem(node.filesystem.0.clone())
        .await?;

    // A read-modify-write of the whole file: the write is a
    // compare-and-swap on the contents read, so a write committed
    // in between (another device or client on the same file) is
    // never dropped. On a stale read, the file is read and the
    // chunk spliced again.
    let name = node.name.clone();
    let mut read = Some(node);
    for _ in 0..BYTE_WRITE_ATTEMPTS {
      let node = match read.take() {
        Some(node) => node,
        None => find().await?,
      };

      // A node key differing from the filesystem's marks an
      // unfinished filesystem key rotation: the write keeps the
      // node's current key (rotation is the single converger).
      let encryption_key = match node.encryption_key.clone() {
        Some(id) => id,
        None => filesystem_write_key(&filesystem).await?,
      };

      let checkpointing = node.checkpointing;
      let node_id = node.id.clone();
      // What the compare-and-swap expects the node to still hold.
      let expected = node.data.as_ref().map(|data| data.key.clone());

      let data = match node.data {
        // A file without contents yet.
        None => Vec::new(),
        // Contents under a key awaiting initialization are unknown,
        // not empty: spliced into an empty file, they would be
        // replaced should the key be initialized before the write
        // encrypts (409, see file_contents).
        Some(data) => {
          let key = node
            .encryption_key
            .as_ref()
            .context("Node has data but no encryption key")?;
          std::mem::take(
            &mut *file_contents(
              key,
              data,
              &node_id,
              &name,
              "written at an offset",
            )
            .await?,
          )
        }
      };
      let plaintext =
        splice_file_bytes(data, self.offset, &self.data)?;

      let size = plaintext.len() as u64;
      let checkpoint = checkpoints(
        self.checkpoint,
        checkpointing,
        filesystem.checkpointing,
      )
      .then(|| CheckpointLabel {
        name: self.checkpoint_name.clone(),
        description: self.checkpoint_description.clone(),
      });
      let (data, checkpoint) =
        file_data(&node_id, &encryption_key, &plaintext, checkpoint)
          .await?;

      // See UpdateNodeData.
      if let Some(written) =
        query::node::update_node_data_checkpointed_if(
          node_id,
          &filesystem.id,
          encryption_key,
          data,
          size,
          checkpoint,
          expected.as_deref(),
        )
        .await?
      {
        return Ok(
          served_node(&access, written, &path, &interpolation).await,
        );
      }
    }

    Err(
      mogh_error::anyhow::anyhow!(
        "File '{name}' kept changing concurrently, try again"
      )
      .status_code(StatusCode::CONFLICT),
    )
  }
}

/// The file contents with `bytes` written at `offset` (a gap past
/// the end zero-filled), for [UpdateNodeDataBytes].
///
/// The offset is client controlled: the arithmetic and the
/// zero-fill allocation a huge offset would force are bounded by
/// [MAX_FILE_BYTES] (400). File contents are text, and every read
/// decrypts them as UTF-8, so a write leaving them invalid (binary
/// data, or a chunk ending inside a multi-byte character) is
/// refused (400) before anything is stored: committed, it would
/// make every later read and byte write of the file fail.
fn splice_file_bytes(
  mut data: Vec<u8>,
  offset: u64,
  bytes: &[u8],
) -> mogh_error::Result<Vec<u8>> {
  let offset = usize::try_from(offset)
    .ok()
    .filter(|offset| *offset <= MAX_FILE_BYTES)
    .with_context(|| {
      format!(
        "Write offset exceeds the {MAX_FILE_BYTES} byte file size limit"
      )
    })
    .status_code(StatusCode::BAD_REQUEST)?;
  let end = offset
    .checked_add(bytes.len())
    .filter(|end| *end <= MAX_FILE_BYTES)
    .with_context(|| {
      format!(
        "Write extends past the {MAX_FILE_BYTES} byte file size limit"
      )
    })
    .status_code(StatusCode::BAD_REQUEST)?;
  if data.len() < end {
    data.resize(end, 0);
  }
  data[offset..end].copy_from_slice(bytes);
  if let Err(e) = std::str::from_utf8(&data) {
    return Err(
      mogh_error::anyhow::anyhow!(
        "Write leaves the file contents invalid UTF-8 (at byte {}): file contents must be text",
        e.valid_up_to()
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(data)
}

//

impl Resolve<WriteArgs> for RotateNodeEnvelopeKey {
  #[instrument(
    "RotateNodeEnvelopeKey",
    skip_all,
    fields(
      operator = %client,
      node = super::span::id(&self.id),
      interpolated = self.interpolated,
      environments = super::span::joined(&self.environments),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    // `file:update` required before the lookup, which reads the
    // list item (no contents) first: a client holding it nowhere
    // gets 403 for any id, and the file's ciphertext is read only
    // once the client may rotate it. A re-wrap leaves the contents,
    // and so the synced tree, alone.
    let (item, path) = writable_node(
      &access,
      &[Capability::FileUpdate],
      self.id.clone(),
      ManagedGuard::Never,
    )
    .await?;
    access.ensure_path(
      Capability::FileUpdate,
      &item.filesystem,
      &path,
    )?;
    // Archived (or on an archived filesystem): restore it first.
    query::node::ensure_writable(
      &item.name,
      item.archived.is_some(),
      &item.filesystem,
    )
    .await?;
    let node = query::node::get_node(&self.id.0).await?;
    // Moved to another filesystem since the check, whose grants
    // were not asked: try again.
    if node.filesystem != item.filesystem {
      return Err(
        mogh_error::anyhow::anyhow!(
          "File '{}' moved concurrently, try again",
          node.name
        )
        .status_code(StatusCode::CONFLICT),
      );
    }
    // Validated before the rotation. The response settings must
    // not fail a request whose write already committed (the audit
    // record and change events follow the result).
    let interpolation = client_interpolation_with(
      &access,
      self.interpolated,
      self.environments,
    )
    .await?;
    // No-op if node has no data.
    let Some(data) = node.data else {
      return Ok(node.into_entity(None));
    };
    let encryption_key = node
      .encryption_key
      .context("Node has data but no encryption key")?;
    // Re encrypt data with new envelope key. The plaintext is
    // unchanged: the envelope-only write keeps the stored size.
    // Guarded on the envelope read: a write in between is a 409,
    // never reverted.
    let expected_key = data.key.clone();
    let data =
      rotate_envelope_key(&encryption_key.0, data, &node.id.0)
        .await?;
    let node = query::node::update_node_envelope(
      self.id,
      encryption_key,
      data,
      &expected_key,
    )
    .await?;
    Ok(served_node(&access, node, &path, &interpolation).await)
  }
}

//

impl Resolve<WriteArgs> for MoveNode {
  #[instrument(
    "MoveNode",
    skip_all,
    fields(
      operator = %client,
      node = super::span::id(&self.id),
      filesystem = super::span::opt_id(&self.filesystem),
      parent = self.parent,
      interpolated = self.interpolated,
      environments = super::span::joined(&self.environments),
    )
  )]
  async fn resolve(
    mut self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    let (node, path) = writable_node(
      &access,
      &[Capability::FileMove],
      self.id.clone(),
      ManagedGuard::Always,
    )
    .await?;

    // A move hands the node and everything below it to the holders
    // of the path it lands at (another filesystem's readers, a
    // folder entry's): it takes `file:move` and `file:read` on all
    // of them, and `file:create` on all of them where they land, or
    // a client could move files it cannot read where it reads, or a
    // whole tree below a folder it may only create empty.
    let folder = is_folder(node.kind);
    access.ensure_tree(
      Capability::FileMove,
      &node.filesystem,
      &path,
      folder,
    )?;
    access.ensure_tree(
      Capability::FileRead,
      &node.filesystem,
      &path,
      folder,
    )?;
    let destination = match &self.filesystem {
      Some(filesystem)
        if !super::same_id(filesystem, &node.filesystem) =>
      {
        ensure_writable_filesystem(
          &access,
          Capability::FileCreate,
          filesystem,
          true,
        )
        .await?;
        filesystem.clone()
      }
      // Naming the node's own filesystem is a plain move within it.
      _ => node.filesystem.clone(),
    };
    // The folder the node lands in, the destination's root when the
    // request names none: one value for the landing check, the
    // answer's read check and the move itself, so the path
    // authorized is the path the node goes to (never its current
    // folder, nor on another filesystem whatever folder there has
    // its folder's inode).
    let parent = self.parent.unwrap_or(query::node::ROOT_INODE);
    let landed = joined(
      &parent_path(&access, &destination, parent).await?,
      &node.name,
    );
    access.ensure_tree(
      Capability::FileCreate,
      &destination,
      &landed,
      folder,
    )?;
    ensure_landing_len(&node.filesystem, node.inode, folder, &landed)
      .await?;

    let interpolation = client_interpolation_with(
      &access,
      self.interpolated.unwrap_or_default(),
      std::mem::take(&mut self.environments),
    )
    .await?;

    // The move re-reads the node under its lock, and refuses (409)
    // if it left the filesystem authorized here in the meantime.
    let source = node.filesystem;
    let node =
      query::node::move_node(&self.id, &source, &destination, parent)
        .await?;
    // Committed: announced even when the rotation below fails.
    super::committed();
    if node.filesystem.0 != source.0 {
      rekey_moved_subtree(&node).await?;
    }
    Ok(served_node(&access, node, &landed, &interpolation).await)
  }
}

/// A cross filesystem move carries the subtree's data over under
/// the source filesystem's encryption key: re-wrap it (checkpoints
/// first, compare-and-swap per node like every rotation) under the
/// destination's, so the destination's `unrotated_nodes` health
/// count — which the client contract reads as "a key rotation is
/// unfinished" — stays at 0. A destination that never adopted a
/// key pins the current default here, exactly as its first file
/// write would.
async fn rekey_moved_subtree(
  moved: &NodeRecord,
) -> mogh_error::Result<()> {
  let filesystem =
    query::filesystem::fetch_any(&moved.filesystem).await?;
  let unrotated = query::data_key::list_data_keys(
    &query::data_key::DataKeySet::Subtree {
      filesystem: &filesystem.id,
      root_inode: moved.inode,
      key: filesystem.encryption_key.as_ref(),
    },
    None,
    1,
  )
  .await?;
  if unrotated.is_empty() {
    return Ok(());
  }
  let key = filesystem_write_key(&filesystem).await?;
  crate::encryption::rotate_subtree_onto_key(
    &filesystem.id,
    moved.inode,
    &key,
  )
  .await
  .map_err(|e| {
    e.error.context(
      "Node moved to the new filesystem but could not be \
        rotated onto its encryption key; fix the cause and save \
        the filesystem's encryption key again to rotate the \
        remainder",
    )
  })?;
  Ok(())
}

//

impl Resolve<WriteArgs> for DeleteNode {
  #[instrument(
    "DeleteNode",
    skip_all,
    fields(
      operator = %client,
      node = super::span::id(&self.id),
      move_children = self.move_children,
      interpolated = self.interpolated,
      environments = super::span::joined(&self.environments),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Purging an already archived node (the second-stage delete)
    // stays allowed on a managed filesystem, see ManagedGuard.
    let access = Access::of(client).await?;
    let (node, path) = writable_node(
      &access,
      &[Capability::FileDelete, Capability::FilePurge],
      self.id.clone(),
      ManagedGuard::UnlessArchived,
    )
    .await?;
    let folder = is_folder(node.kind);
    // Moving the children to another folder is a move of each: it
    // takes `file:move` and `file:read` on them, and `file:create`
    // on them where they land, a child folder's subtree included
    // (ignored on an archived node, whose purge takes the subtree).
    if let Some(destination) = self
      .move_children
      .filter(|_| folder && node.archived.is_none())
    {
      let parent =
        parent_path(&access, &node.filesystem, destination).await?;
      for child in query::node::list_child_nodes(
        node.filesystem.clone(),
        node.inode,
        &[],
        Page::ALL,
        Default::default(),
      )
      .await?
      {
        let child_path = joined(&path, &child.name);
        let child_folder = is_folder(child.kind);
        for capability in [Capability::FileMove, Capability::FileRead]
        {
          access.ensure_tree(
            capability,
            &node.filesystem,
            &child_path,
            child_folder,
          )?;
        }
        access.ensure_tree(
          Capability::FileCreate,
          &node.filesystem,
          &joined(&parent, &child.name),
          child_folder,
        )?;
      }
      // The children land in `parent` with everything below them:
      // the deepest path below the folder, now below `parent`.
      let below =
        query::node::deepest_below(&node.filesystem, node.inode)
          .await?;
      if below > 0 {
        ensure_node_path_len(&parent, below)?;
      }
    }
    // Validated before the delete: the response settings must not
    // fail a request whose write already committed.
    let interpolation = client_interpolation_with(
      &access,
      self.interpolated,
      self.environments,
    )
    .await?;
    // The delete re-reads the node under its lock, and refuses
    // (409) if it left the filesystem checked here in the meantime.
    // Archived by then, it is purged by a client holding
    // `file:purge` on it (and a folder's subtree) only (403
    // otherwise, see delete_mode_by).
    let purge = delete_mode_by(
      access.allows_tree(
        Capability::FileDelete,
        &node.filesystem,
        &path,
        folder,
      ),
      access.allows_tree(
        Capability::FilePurge,
        &node.filesystem,
        &path,
        folder,
      ),
      false,
    );
    let deleted = query::node::delete_node_with(
      self.id,
      &node.filesystem,
      self.move_children,
      purge,
    )
    .await?;
    served_nodes_lossy(&access, deleted, &interpolation).await
  }
}

//

impl Resolve<WriteArgs> for BatchDeleteNodes {
  #[instrument(
    "BatchDeleteNodes",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
      interpolated = self.interpolated,
      environments = super::span::joined(&self.environments),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    // Validated before the delete: the response settings must not
    // fail a request whose write already committed.
    let interpolation = client_interpolation_with(
      &access,
      self.interpolated,
      self.environments,
    )
    .await?;
    // Ids the client cannot write are filtered out; anything else
    // (unknown id, managed filesystem) fails the batch, see
    // permitted_nodes. Archived nodes purge without touching the
    // active tree, so the managed guard does not apply to them (see
    // DeleteNode).
    let nodes = permitted_nodes(
      &access,
      &[Capability::FileDelete, Capability::FilePurge],
      self.ids,
      BatchGate::Path,
      ManagedGuard::UnlessArchived,
    )
    .await?;
    if nodes.is_empty() {
      return Ok(Vec::new());
    }
    // Archived nodes are purged where the client holds `file:purge`
    // only: elsewhere they are left out like the ids above (see
    // delete_mode). Each node goes with the filesystem it was
    // authorized on, checked again under the delete's lock (409 if
    // it moved).
    let requested = nodes
      .iter()
      .map(|(node, _)| node.id.clone())
      .collect::<Vec<_>>();
    let deleted = query::node::batch_delete_nodes_with(
      nodes
        .into_iter()
        .map(|(node, path)| {
          let folder = is_folder(node.kind);
          let purge = delete_mode_by(
            access.allows_tree(
              Capability::FileDelete,
              &node.filesystem,
              &path,
              folder,
            ),
            access.allows_tree(
              Capability::FilePurge,
              &node.filesystem,
              &path,
              folder,
            ),
            true,
          );
          (node.id, node.filesystem, purge)
        })
        .collect(),
    )
    .await?;
    let mut deleted =
      served_nodes_lossy(&access, deleted, &interpolation).await?;
    in_request_order(&mut deleted, &requested, |node| &node.id);
    Ok(deleted)
  }
}

//

impl Resolve<WriteArgs> for RestoreNode {
  #[instrument(
    "RestoreNode",
    skip_all,
    fields(
      operator = %client,
      node = super::span::id(&self.id),
      interpolated = self.interpolated,
      environments = super::span::joined(&self.environments),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    let (node, path) = writable_node(
      &access,
      &[Capability::FileRestore],
      self.id.clone(),
      ManagedGuard::Always,
    )
    .await?;
    // A node that is not archived (refused by the restore, 400) is
    // checked where it is, so the refusal tells nothing of a node
    // the client may not restore.
    if node.archived.is_none() {
      access.ensure_tree(
        Capability::FileRestore,
        &node.filesystem,
        &path,
        is_folder(node.kind),
      )?;
    }
    // Validated before the restore: the response settings must
    // not fail a request whose write already committed (the
    // audit record and change events follow the result).
    let interpolation = client_interpolation_with(
      &access,
      self.interpolated,
      self.environments,
    )
    .await?;
    // The restore re-reads the node under its lock, and refuses
    // (409) if it left the filesystem checked here in the meantime.
    // `file:restore` is checked on the path the node comes back to
    // (a folder's subtree with it), decided under that lock: the
    // root when its folder is archived or gone, under a
    // ` (restored)` name when an active sibling took its own.
    let restored = query::node::restore_node_with(
      self.id,
      &node.filesystem,
      |landing| {
        access.ensure_tree(
          Capability::FileRestore,
          &node.filesystem,
          &landing.path,
          is_folder(landing.kind()),
        )
      },
    )
    .await?;
    served_nodes_lossy(&access, restored, &interpolation).await
  }
}

//

impl Resolve<WriteArgs> for BatchRestoreNodes {
  #[instrument(
    "BatchRestoreNodes",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
      interpolated = self.interpolated,
      environments = super::span::joined(&self.environments),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    // Validated before the restores: the response settings must
    // not fail a request whose writes already committed.
    let interpolation = client_interpolation_with(
      &access,
      self.interpolated,
      self.environments,
    )
    .await?;
    // Ids on filesystems the client restores nothing in are
    // filtered out; anything else (unknown id, managed filesystem)
    // fails the batch, see permitted_nodes. The archive state rides
    // along so the loop below needs no second fetch.
    let nodes = permitted_nodes(
      &access,
      &[Capability::FileRestore],
      self.ids,
      BatchGate::Filesystem,
      ManagedGuard::Always,
    )
    .await?
    .into_iter()
    .map(|(node, _)| {
      (node.id, node.archived.is_some(), node.filesystem)
    })
    .collect::<Vec<_>>();
    let requested =
      nodes.iter().map(|(id, ..)| id.clone()).collect::<Vec<_>>();
    // Unlike RestoreNode, an id that is not archived is skipped
    // rather than an error: that covers plain active nodes, and
    // an id already restored along with an earlier id's subtree
    // (overlapping selection) — tracked from the restored rows,
    // which the batch's single transaction has already applied.
    // Behind an owned mutex only because the per-id futures can
    // neither borrow the loop's state mutably nor borrow it at
    // all (they are 'static apart from the transaction); the loop
    // is sequential.
    let already_restored = std::sync::Arc::new(
      std::sync::Mutex::new(std::collections::HashSet::new()),
    );
    // Shared by the per-id futures for the same reason.
    let gate = std::sync::Arc::new(access.clone());
    let restored =
      restore_all_in_tx(nodes, |tx, (id, archived, filesystem)| {
        let already_restored = already_restored.clone();
        let access = gate.clone();
        Box::pin(async move {
          let lock = || {
            already_restored.lock().unwrap_or_else(|e| e.into_inner())
          };
          if !archived || lock().contains(&id.0) {
            return Ok(Vec::new());
          }
          // Where the node comes back is decided under its lock (see
          // RestoreNode): an id the client may not restore there is
          // left archived, like the ids filtered out above.
          let named = id.clone();
          let landing =
            query::node::restore_landing(tx, id, &filesystem).await?;
          if !access.allows_tree(
            Capability::FileRestore,
            &filesystem,
            &landing.path,
            is_folder(landing.kind()),
          ) {
            // Its record says why the batch left it out.
            crate::audit::refused_in_batch(&named);
            return Ok(Vec::new());
          }
          let restored =
            query::node::restore_node_at(tx, landing).await?;
          lock()
            .extend(restored.iter().map(|node| node.id.0.clone()));
          Ok(restored)
        })
      })
      .await?
      .into_iter()
      .flatten()
      .collect();
    let mut restored =
      served_nodes_lossy(&access, restored, &interpolation).await?;
    in_request_order(&mut restored, &requested, |node| &node.id);
    Ok(restored)
  }
}

//

impl Resolve<WriteArgs> for CopyNode {
  #[instrument(
    "CopyNode",
    skip_all,
    fields(
      operator = %client,
      node = super::span::text(&self.name),
      copy_node = super::span::id(&self.id),
      parent = self.parent,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Before the lookup: a client holding `file:create` nowhere gets
    // 403, never a 404 telling the ids apart.
    let access = Access::of(client).await?;
    access.require(Capability::FileCreate)?;
    let source = query::node::get_node(&self.id.0).await?;
    // The copy lands in the same (source) filesystem.
    ensure_writable_filesystem(
      &access,
      Capability::FileCreate,
      &source.filesystem,
      true,
    )
    .await?;
    // A copy reads its source (and a folder's subtree) and creates
    // the copy where it lands (a folder's subtree with it):
    // `file:read` on the one, `file:create` on the other, or a
    // client could copy what it cannot read to where it reads, or a
    // whole tree below a folder it may only create empty.
    let source_path =
      query::node::node_path(&source.filesystem, source.inode)
        .await?;
    access.ensure_tree(
      Capability::FileRead,
      &source.filesystem,
      &source_path,
      is_folder(source.kind),
    )?;
    // Archived (or on an archived filesystem): restore it first,
    // like every other node write. The archive is not the active
    // tree: an archived file copied would come back without a
    // restore, an archived folder's subtree (archived with it, and
    // skipped by the walk) not at all.
    query::node::ensure_writable(
      &source.name,
      source.archived.is_some(),
      &source.filesystem,
    )
    .await?;
    let name = validate_node_name(&self.name)?;
    let filesystem =
      query::filesystem::get_filesystem(source.filesystem.0.clone())
        .await?;
    let parent = self.parent.unwrap_or(source.parent);
    let landed = joined(
      &parent_path(&access, &source.filesystem, parent).await?,
      &name,
    );
    access.ensure_tree(
      Capability::FileCreate,
      &source.filesystem,
      &landed,
      is_folder(source.kind),
    )?;
    ensure_landing_len(
      &source.filesystem,
      source.inode,
      is_folder(source.kind),
      &landed,
    )
    .await?;
    // The copies keep their sources' own retentions (as their
    // checkpointing modes): one other than 0 puts a finite retention
    // in force where the copy lands, which removes checkpoints there
    // (see retention_removes).
    if query::node::finite_retention_in_tree(
      &source.filesystem,
      source.inode,
    )
    .await?
      && !access.allows_tree(
        Capability::CheckpointDelete,
        &source.filesystem,
        &landed,
        is_folder(source.kind),
      )
    {
      return Err(retention_refused(&retention_place(is_folder(
        source.kind,
      ))));
    }
    let root =
      copy_node_tree(source, parent, name, &filesystem).await?;
    Ok(
      served_node(&access, root, &landed, &Interpolation::Disabled)
        .await,
    )
  }
}

/// Where a node's retention removes checkpoints, for its refusal
/// ([retention_refused]).
fn retention_place(folder: bool) -> String {
  if folder {
    String::from("the folder and everything below it")
  } else {
    String::from("the file's path")
  }
}

/// Copy `source` under `parent` with `name`, recursively for
/// folders. The tree is snapshotted before anything is created, so
/// a copy landing inside the source tree (copying a folder into
/// itself or a subfolder) is not picked up and copied again. Not
/// transactional: a failure part way leaves the nodes copied so
/// far in place.
async fn copy_node_tree(
  source: NodeRecord,
  parent: u64,
  name: String,
  filesystem: &FilesystemRecord,
) -> mogh_error::Result<NodeRecord> {
  // Snapshot: every node under the source, discovered parent
  // first, before any copy exists. Only ids and inodes are held;
  // file data is fetched per node while copying.
  let source_inode = source.inode;
  let source_kind = source.kind;
  let mut pending = Vec::new();
  let mut folders = match source_kind {
    NodeKind::Folder => vec![source_inode],
    NodeKind::File => Vec::new(),
  };
  while let Some(folder_inode) = folders.pop() {
    for child in query::node::list_child_nodes(
      filesystem.id.clone(),
      folder_inode,
      &[],
      Page::ALL,
      Default::default(),
    )
    .await?
    {
      if let NodeKind::Folder = child.kind {
        folders.push(child.inode);
      }
      pending.push(child);
    }
  }

  // Every file is decrypted and encrypted again under its key: the
  // keys must all be usable before the first copy is made, so a key
  // awaiting initialization (409) or unreachable (503) refuses the
  // copy instead of leaving it half made.
  let mut keys = std::collections::HashSet::new();
  keys.extend(source.encryption_key.iter().map(|key| key.0.clone()));
  keys.extend(
    pending
      .iter()
      .filter_map(|node| node.encryption_key.as_ref())
      .map(|key| key.0.clone()),
  );
  for key in &keys {
    usable_encryption_key(key).await?;
  }

  let root = copy_node(source, parent, name, filesystem).await?;
  // Each copy commits on its own: announced as it lands, so a
  // failure part way still tells the devices of the copies made.
  super::committed();

  // Source folder inode -> its copy's inode, so every pending node
  // lands under the copy of its parent. Discovery order guarantees
  // a parent's mapping exists before its children come up.
  let mut copied_folders =
    std::collections::HashMap::from([(source_inode, root.inode)]);
  for child in pending {
    let parent = *copied_folders
      .get(&child.parent)
      .context("Copy walk missed a parent folder")?;
    let record = query::node::get_node(&child.id.0).await?;
    let name = record.name.clone();
    let source_inode = record.inode;
    let copied = copy_node(record, parent, name, filesystem).await?;
    super::committed();
    if let NodeKind::Folder = copied.kind {
      copied_folders.insert(source_inode, copied.inode);
    }
  }

  Ok(root)
}

/// Copy a single node row under `parent` with `name`. File data is
/// decrypted and re-encrypted for the new node: envelopes bind to
/// node ids, so ciphertext cannot be shared between rows. The copy
/// is created with its data in one transaction (see
/// query::node::create_file_node), and checkpoints like a fresh
/// write when checkpointing applies.
async fn copy_node(
  source: NodeRecord,
  parent: u64,
  name: String,
  filesystem: &FilesystemRecord,
) -> mogh_error::Result<NodeRecord> {
  let body = CreateNodeQuery {
    filesystem: source.filesystem.clone(),
    parent,
    name,
    perm: source.perm,
    kind: source.kind,
    checkpointing: Some(source.checkpointing),
    checkpoint_retention: source.checkpoint_retention,
    interpolation: Some(source.interpolation),
  };
  let (Some(data), Some(encryption_key)) =
    (source.data, source.encryption_key)
  else {
    return query::node::create_node(body).await;
  };
  let bytes = file_contents(
    &encryption_key,
    data,
    &source.id,
    &source.name,
    "copied",
  )
  .await?;
  let size = bytes.len() as u64;
  let id = NodeId::from_u128(new_id().as_u128());
  // The copy's mode is the source's: it checkpoints as a fresh
  // write would, unnamed (pruned by the retention like any other).
  let checkpoint =
    checkpoints(None, source.checkpointing, filesystem.checkpointing)
      .then(CheckpointLabel::default);
  let (data, checkpoint) =
    file_data(&id, &encryption_key, &bytes, checkpoint).await?;

  query::node::create_file_node(
    body,
    CreateNodeData {
      id,
      encryption_key,
      data,
      size,
      checkpoint,
      synced_oid: None,
    },
  )
  .await
}

#[cfg(test)]
mod tests {
  use super::*;

  /// The checkpoint rule of every file write: an explicit flag wins,
  /// else the node's mode, `Inherit` taking the filesystem's.
  #[test]
  fn checkpoints_follow_the_explicit_flag_then_the_modes() {
    use CheckpointingMode::{Disabled, Enabled, Inherit};
    for filesystem in [Enabled, Disabled] {
      for mode in [Enabled, Inherit, Disabled] {
        assert!(checkpoints(Some(true), mode, filesystem));
        assert!(!checkpoints(Some(false), mode, filesystem));
      }
      assert!(checkpoints(None, Enabled, filesystem));
      assert!(!checkpoints(None, Disabled, filesystem));
      assert_eq!(
        checkpoints(None, Inherit, filesystem),
        filesystem == Enabled
      );
    }
  }

  /// Byte writes land at their offset (zero-filling a gap), stay
  /// within the size limit, and never leave the contents invalid
  /// UTF-8, which would make every later read of the file fail.
  #[test]
  fn splice_file_bytes_keeps_contents_text() {
    let splice = |data: &str, offset: u64, bytes: &[u8]| {
      splice_file_bytes(data.as_bytes().to_vec(), offset, bytes)
    };
    assert_eq!(splice("hello", 0, b"J").unwrap(), b"Jello");
    assert_eq!(
      splice("hello", 5, b" world").unwrap(),
      b"hello world"
    );
    assert_eq!(splice("", 2, b"x").unwrap(), b"\0\0x");
    // A multi-byte character written whole, over ASCII.
    assert_eq!(
      splice("cafe", 3, "é".as_bytes()).unwrap(),
      "café".as_bytes()
    );

    // A chunk ending inside a character (the first byte of `é`),
    // one starting inside a character (its continuation byte), one
    // overwriting half of a character, or binary data: 400, nothing
    // to store.
    for (data, offset, bytes) in [
      ("caf", 3, &b"\xC3"[..]),
      ("cafe", 4, &b"\xA9"[..]),
      ("café", 4, &b"x"[..]),
      ("", 0, &b"\x00\x01\xFF\xFE"[..]),
    ] {
      let err = splice(data, offset, bytes).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{bytes:?}");
      assert!(
        format!("{:#}", err.error).contains("invalid UTF-8"),
        "{bytes:?}"
      );
    }
    // Overwriting a character's first byte with a complete one
    // leaves its continuation byte dangling: refused as well.
    let err = splice("é", 0, b"e").unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);

    // The size limit, on the offset and on the end.
    let over = MAX_FILE_BYTES as u64 + 1;
    assert_eq!(
      splice("", over, b"").unwrap_err().status,
      StatusCode::BAD_REQUEST
    );
    assert_eq!(
      splice("", MAX_FILE_BYTES as u64, b"x").unwrap_err().status,
      StatusCode::BAD_REQUEST
    );
    assert_eq!(
      splice("", u64::MAX, b"x").unwrap_err().status,
      StatusCode::BAD_REQUEST
    );
  }
}
