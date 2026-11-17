use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    CheckpointingMode, InterpolationMode, U64,
    filesystem::FilesystemId,
    node::{NodeEntity, NodeId, NodeKind},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateNode",
  description = "Create a new node",
  request_body(content = CreateNode),
  responses(
    (status = 200, description = "The created node", body = CreateNodeResponse),
    (status = 403, description = "Needs file:create covering the new node's path (a checkpoint retention other than 0: checkpoint:delete there too, a folder's subtree included)", body = mogh_error::Serror),
    (status = 400, description = "An invalid name, a perm above 0o7777, a parent that is no active folder, or a path beyond 4096 bytes", body = mogh_error::Serror),
    (status = 404, description = "No active filesystem, or no active parent folder", body = mogh_error::Serror),
    (status = 409, description = "The encryption key is archived or awaits initialization", body = mogh_error::Serror),
    (status = 503, description = "The encryption key fails to load (its KMS / provider cannot be reached)", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_node() {}

/// Create filesystem node. Needs `file:create` covering the new
/// node's path: the filesystem, or a path entry on the parent or
/// above it (403). A file's data encrypts under the
/// filesystem's key, which must be usable first, so no file is
/// left without data: 409 for an archived key or one awaiting
/// initialization, 503 for one failing to load (its KMS / key
/// provider cannot be reached), the reason in the message. The
/// node's path in the filesystem is at most 4096 bytes
/// ([MAX_NODE_PATH_BYTES](crate::entities::node::MAX_NODE_PATH_BYTES); 400).
/// Response: [CreateNodeResponse].
#[typeshare]
#[derive(Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateNodeResponse)]
#[error(mogh_error::Error)]
pub struct CreateNode {
  /// The filesystem ID. It must exist and not be archived: an
  /// archived filesystem takes no writes (404).
  pub filesystem: FilesystemId,
  /// parent inode number.
  /// Default: 1 (the root node).
  /// The parent must be an active folder on the filesystem (404).
  #[cfg_attr(feature = "utoipa", schema(minimum = 1, default = 1))]
  #[serde(default = "default_parent")]
  pub parent: U64,
  /// The name of the node. It becomes a path component on the
  /// devices mounting the filesystem, so it is trimmed and must
  /// be a single ordinary component. So not empty, not `.` or `..`,
  /// and without `/` or NUL characters (400). At most 255 bytes
  /// (400).
  pub name: String,
  /// The file permission integer, a file mode: at most 0o7777 (the
  /// permission bits and setuid / setgid / sticky; 400 above).
  /// Usually represented as octet like 0o644.
  /// If not provided, tmpfs mounts deliver the node private to
  /// their owner (FUSE mounts show 0o755 / 0o644, and let in only
  /// their own uids):
  /// - Folder: 0o700
  /// - File: 0o600
  pub perm: Option<u16>,
  /// The kind of node.
  /// - Folder
  /// - File
  ///
  /// Default: **Folder**
  #[cfg_attr(feature = "utoipa", schema(default = "Folder"))]
  #[serde(default)]
  pub kind: NodeKind,
  /// The file checkpointing mode
  /// - `"Inherit"` (default)
  /// - `"Enabled"`
  /// - `"Disabled"`
  pub checkpointing: Option<CheckpointingMode>,
  /// The interpolation mode (only for files)
  /// - `"Inherit"` (inherit from filesystem option) (default)
  /// - `"Brackets"` (`[[SECRET]]`)
  /// - `"CurlyBrackets"` (`{{SECRET}}`)
  /// - `"EnvVar"` (`${SECRET}`)
  /// - `"Disabled"` (Interpolation disabled for this file)
  pub interpolation: Option<InterpolationMode>,
  /// Data associated with the node.
  /// For files, this contains the file contents. Contents encrypt
  /// under the filesystem's encryption key.
  pub data: Option<String>,
  /// Whether to store the contents as a restorable checkpoint.
  /// Default: the new node's `checkpointing` mode (`Inherit`, the
  /// default, takes the filesystem's). `true` records one and
  /// `false` skips it either way.
  pub checkpoint: Option<bool>,
  /// Save the create's checkpoint (a file's, when it checkpoints)
  /// with this name: a named checkpoint is kept beyond the retention
  /// and does not count. Unset, it is unnamed, and the retention
  /// removes it like any other once newer ones replace it.
  pub checkpoint_name: Option<String>,
  /// Save the checkpoint with this description
  pub checkpoint_description: Option<String>,
  /// Whether to interpolate secrets into returned file contents.
  /// Contents that do not interpolate (eg. a placeholder naming a
  /// secret the environments do not hold) leave the answer
  /// without them (`data` null): the write itself succeeded.
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  #[serde(default)]
  pub environments: Vec<String>,
  /// How many unnamed checkpoints the file (a folder: the
  /// files below it) keeps (see
  /// [crate::entities::node::NodeEntity::checkpoint_retention]). Unset
  /// inherits the nearest folder's above, else the
  /// filesystem's, else Cicada's `default_checkpoint_retention`. `0` keeps every checkpoint. At most
  /// `100000` (400). A value other than `0` removes checkpoints, so
  /// it also needs `checkpoint:delete` on the new node's path (a
  /// folder: everything below it too) (403).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint_retention: Option<u32>,
}

crate::redact::debug_redacting!(CreateNode {
  filesystem,
  parent,
  name,
  perm,
  kind,
  checkpointing,
  interpolation,
  data: secret,
  checkpoint,
  checkpoint_name,
  checkpoint_description,
  interpolated,
  environments,
  checkpoint_retention,
});

fn default_parent() -> u64 {
  1
}

/// Response for [CreateNode].
#[typeshare]
pub type CreateNodeResponse = NodeEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateNode",
  description = "Update a node",
  request_body(content = UpdateNode),
  responses(
    (status = 200, description = "The updated node", body = UpdateNodeResponse),
    (status = 400, description = "The node is archived, or on an archived filesystem: restore it first; an invalid name or a perm above 0o7777; a new path beyond 4096 bytes (a folder's deepest path below it included)", body = mogh_error::Serror),
    (status = 403, description = "Needs file:update on the node (a new name: file:rename, and file:read and file:create at the new path; a new parent: file:move, file:read and file:create at the destination; a folder's subtree included; a checkpoint retention other than 0, or its clear: checkpoint:delete where the node ends up)", body = mogh_error::Serror),
    (status = 404, description = "No active folder at the new parent", body = mogh_error::Serror),
    (status = 409, description = "A move raced another write: read the tree again and retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_node() {}

/// Update a filesystem node. Response: [UpdateNodeResponse].
///
/// Each part needs its capability on the node (its filesystem, or
/// a path entry covering it; a folder's rename or move needs it on
/// everything below the folder too): `perm`, `checkpointing` and
/// `interpolation` `file:update`, a new name `file:rename`, a new
/// parent `file:move`. A rename or a move lands the node at a new
/// path, which hands it to that path's readers: it also takes
/// `file:read` on the node and `file:create` covering the new path,
/// a folder's subtree included on both sides (a path entry naming
/// the new path alone, without `/*`, does not cover a folder
/// landing there). The request needs one of
/// its parts' capabilities (403 otherwise); a name or parent sent
/// unchanged needs nothing more. The new path is at most 4096
/// bytes ([MAX_NODE_PATH_BYTES](crate::entities::node::MAX_NODE_PATH_BYTES)), a folder's
/// deepest path below it included (400): a node already beyond it
/// moves to a shorter path.
///
/// An archived node, or a node on an archived filesystem, is a 400:
/// restore it first.
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateNodeResponse)]
#[error(mogh_error::Error)]
pub struct UpdateNode {
  /// The node id
  pub id: NodeId,
  /// parent inode number. The new parent must be an active folder
  /// on the node's filesystem (404; an archived folder or a file
  /// is a 400). A change of parent is a move, checked like
  /// [MoveNode]: an archived node is not moved (400, restore it
  /// first), nor a folder into its own subtree (400), and a move
  /// racing another one may be a conflict (409, retry).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub parent: Option<U64>,
  /// The name of the node. Trimmed; it must be a single ordinary
  /// path component: not empty, not `.` or `..`, and without `/`
  /// or NUL characters (400). At most 255 bytes (400).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// The file permission integer, a file mode: at most 0o7777 (the
  /// permission bits and setuid / setgid / sticky; 400 above).
  /// Usually represented as octet like 0o644.
  /// If not provided, tmpfs mounts deliver the node private to
  /// their owner (FUSE mounts show 0o755 / 0o644, and let in only
  /// their own uids):
  /// - Folder: 0o700
  /// - File: 0o600
  #[serde(skip_serializing_if = "Option::is_none")]
  pub perm: Option<u16>,
  /// The file checkpointing mode
  /// - `"Inherit"` (default)
  /// - `"Enabled"`
  /// - `"Disabled"`
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpointing: Option<CheckpointingMode>,
  /// The interpolation mode (only for files)
  /// - `"Inherit"` (inherit from filesystem option) (default)
  /// - `"Brackets"` (`[[SECRET]]`)
  /// - `"CurlyBrackets"` (`{{SECRET}}`)
  /// - `"EnvVar"` (`${SECRET}`)
  /// - `"Disabled"` (Interpolation disabled for this file)
  #[serde(skip_serializing_if = "Option::is_none")]
  pub interpolation: Option<InterpolationMode>,
  /// Whether to interpolate secrets into returned file contents.
  /// Contents that do not interpolate (eg. a placeholder naming a
  /// secret the environments do not hold) leave the answer
  /// without them (`data` null): the write itself succeeded.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub interpolated: Option<bool>,
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  #[serde(default)]
  pub environments: Vec<String>,
  /// Set how many unnamed checkpoints the file (a folder: the
  /// files below it) keeps (see
  /// [crate::entities::node::NodeEntity::checkpoint_retention]). `0`
  /// keeps every checkpoint. At most `100000` (400). A lowered value
  /// removes checkpoints at the next checkpoint of each secret or
  /// file it applies to, not at once. Needs `file:update`; a value
  /// other than `0` the node does not hold yet also needs
  /// `checkpoint:delete` on its path (a folder: everything below it
  /// too), where it ends up (403), `0` does not.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint_retention: Option<u32>,
  /// Clear the own `checkpoint_retention`, back to inheriting
  /// the nearest folder's above, else the filesystem's,
  /// else Cicada's `default_checkpoint_retention`. Cannot be combined with
  /// `checkpoint_retention` (400). Needs `file:update`, and
  /// `checkpoint:delete` on its path (a folder: everything below it
  /// too) while the node holds a value (403): the inherited one may
  /// be lower.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub clear_checkpoint_retention: Option<bool>,
}

/// Response for [UpdateNode].
#[typeshare]
pub type UpdateNodeResponse = NodeEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateNodeData",
  description = "Update a node's data",
  request_body(content = UpdateNodeData),
  responses(
    (status = 200, description = "The updated node", body = UpdateNodeDataResponse),
    (status = 400, description = "The node is archived, or on an archived filesystem: restore it first", body = mogh_error::Serror),
    (status = 403, description = "Needs file:update on the file", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_node_data() {}

/// Update a filesystem node's encrypted data. Response: [UpdateNodeDataResponse].
///
/// Only files hold data: the request is a 400 on a folder. An
/// archived file, or a file on an archived filesystem, is a 400
/// too: restore it first.
#[typeshare]
#[derive(Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateNodeDataResponse)]
#[error(mogh_error::Error)]
pub struct UpdateNodeData {
  /// The node id
  pub id: NodeId,
  /// The node data
  pub data: String,
  /// Whether to store the contents as a restorable checkpoint.
  /// Default: the node's checkpointing mode (`Inherit` takes the
  /// filesystem's). `true` records one and `false` skips it either
  /// way.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint: Option<bool>,
  /// Save the checkpoint with this name.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint_name: Option<String>,
  /// Save the checkpoint with this description
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint_description: Option<String>,
  /// Whether to interpolate secrets into returned file contents.
  /// Contents that do not interpolate (eg. a placeholder naming a
  /// secret the environments do not hold) leave the answer
  /// without them (`data` null): the write itself succeeded.
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  #[serde(default)]
  pub environments: Vec<String>,
}

crate::redact::debug_redacting!(UpdateNodeData {
  id,
  data: secret,
  checkpoint,
  checkpoint_name,
  checkpoint_description,
  interpolated,
  environments,
});

/// Response for [UpdateNodeData].
#[typeshare]
pub type UpdateNodeDataResponse = NodeEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateNodeDataBytes",
  description = "Update a node's data using bytes + offset",
  request_body(content = UpdateNodeDataBytes),
  responses(
    (status = 200, description = "The updated node", body = UpdateNodeDataBytesResponse),
    (status = 400, description = "A folder, contents left invalid UTF-8, or a file archived while the write ran", body = mogh_error::Serror),
    (status = 403, description = "Needs file:update on the file", body = mogh_error::Serror),
    (status = 404, description = "No active file with the inode on the filesystem", body = mogh_error::Serror),
    (status = 409, description = "The file's encryption key awaits initialization, or the file kept changing", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_node_data_bytes() {}

/// Update a filesystem node's encrypted data using bytes + offset.
/// This is more efficient method than sending entire new data for every write.
/// Response: [UpdateNodeDataBytesResponse].
///
/// Only files hold data: the request is a 400 on a folder. File
/// contents are text: a write leaving them invalid UTF-8 (binary
/// data, or a chunk ending inside a multi-byte character) is a 400
/// too, and nothing is stored. A file whose encryption key awaits
/// initialization is a 409: the contents to write into cannot be
/// read. The inode addresses active files only: an archived one is
/// a 404, and one archived while the write runs a 400.
///
/// The chunk is spliced into the file's current contents and the
/// whole file written back, as a compare-and-swap on the contents
/// read: a write landing on the file in between (another device or
/// client) is never dropped. The splice is redone on the newer
/// contents, and a file that keeps changing is a 409 after a few
/// attempts; retry.
#[typeshare]
#[derive(Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateNodeDataBytesResponse)]
#[error(mogh_error::Error)]
pub struct UpdateNodeDataBytes {
  /// The filesystem id
  pub filesystem: FilesystemId,
  /// The inode number.
  pub inode: U64,
  /// The bytes to write at `offset`, as standard base64 text
  /// (padded).
  #[serde(with = "base64_bytes")]
  #[typeshare(serialized_as = "string")]
  #[cfg_attr(
    feature = "utoipa",
    schema(value_type = String, format = Byte)
  )]
  pub data: Vec<u8>,
  /// The update offset
  pub offset: U64,
  /// Whether to store the contents as a restorable checkpoint.
  /// Default: the node's checkpointing mode (`Inherit` takes the
  /// filesystem's). `true` records one and `false` skips it either
  /// way.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint: Option<bool>,
  /// Save the checkpoint with this name.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint_name: Option<String>,
  /// Save the checkpoint with this description
  #[serde(skip_serializing_if = "Option::is_none")]
  pub checkpoint_description: Option<String>,
  /// Whether to interpolate secrets into returned file contents.
  /// Contents that do not interpolate (eg. a placeholder naming a
  /// secret the environments do not hold) leave the answer
  /// without them (`data` null): the write itself succeeded.
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  #[serde(default)]
  pub environments: Vec<String>,
}

crate::redact::debug_redacting!(UpdateNodeDataBytes {
  filesystem,
  inode,
  data: secret,
  offset,
  checkpoint,
  checkpoint_name,
  checkpoint_description,
  interpolated,
  environments,
});

/// Response for [UpdateNodeDataBytes].
#[typeshare]
pub type UpdateNodeDataBytesResponse = NodeEntity;

/// [UpdateNodeDataBytes::data] on the wire: standard base64 text
/// (1.33 bytes of JSON per byte), not serde's default for bytes, a
/// JSON array with a number per byte (3.5 bytes of JSON per byte of
/// text, and a node of a JSON tree per byte for whatever reads it as
/// one). Every chunk a FUSE mount writes travels this way.
mod base64_bytes {
  use data_encoding::BASE64;
  use serde::{Deserializer, Serializer, de};

  pub fn serialize<S: Serializer>(
    bytes: &[u8],
    serializer: S,
  ) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&BASE64.encode(bytes))
  }

  /// Base64 text, nothing else: an array of numbers (serde's
  /// default for bytes) is refused as "expected base64 text".
  pub fn deserialize<'de, D: Deserializer<'de>>(
    deserializer: D,
  ) -> Result<Vec<u8>, D::Error> {
    deserializer.deserialize_str(Bytes)
  }

  struct Bytes;

  impl<'de> de::Visitor<'de> for Bytes {
    type Value = Vec<u8>;

    fn expecting(
      &self,
      f: &mut std::fmt::Formatter,
    ) -> std::fmt::Result {
      f.write_str("base64 text")
    }

    fn visit_str<E: de::Error>(
      self,
      text: &str,
    ) -> Result<Vec<u8>, E> {
      // Not repeated: the bytes of a file.
      BASE64.decode(text.as_bytes()).map_err(|e| {
        E::custom(format_args!("invalid base64: {}", e.kind))
      })
    }
  }

  #[cfg(test)]
  mod tests {
    use crate::api::write::UpdateNodeDataBytes;

    /// The bytes go out as base64 text, and come back from it only:
    /// an array of numbers is refused, saying base64 text is
    /// expected. Text which is no base64 is refused without repeating
    /// it.
    #[test]
    fn data_travels_as_base64() {
      let request = UpdateNodeDataBytes {
        data: b"hello\xff".to_vec(),
        ..Default::default()
      };
      let json = serde_json::to_value(&request).unwrap();
      assert_eq!(json["data"], "aGVsbG//");
      let back: UpdateNodeDataBytes =
        serde_json::from_value(json).unwrap();
      assert_eq!(back.data, b"hello\xff");
      let e = serde_json::from_str::<UpdateNodeDataBytes>(
        r#"{"filesystem":"fs","inode":1,"offset":0,"data":[104,105,255]}"#,
      )
      .unwrap_err()
      .to_string();
      assert!(e.contains("expected base64 text"), "{e}");
      let empty: UpdateNodeDataBytes = serde_json::from_str(
        r#"{"filesystem":"fs","inode":1,"offset":0,"data":""}"#,
      )
      .unwrap();
      assert!(empty.data.is_empty());
      let e = serde_json::from_str::<UpdateNodeDataBytes>(
        r#"{"filesystem":"fs","inode":1,"offset":0,"data":"s3cr3t!!"}"#,
      )
      .unwrap_err()
      .to_string();
      assert!(e.contains("invalid base64"), "{e}");
      assert!(!e.contains("s3cr3t"), "{e}");
      for refused in [r#""data":[256]"#, r#""data":7"#] {
        let text = format!(
          r#"{{"filesystem":"fs","inode":1,"offset":0,{refused}}}"#
        );
        assert!(
          serde_json::from_str::<UpdateNodeDataBytes>(&text).is_err(),
          "{refused}"
        );
      }
    }
  }
}

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RotateNodeEnvelopeKey",
  description = "Rotate a node's envelope key",
  request_body(content = RotateNodeEnvelopeKey),
  responses(
    (status = 200, description = "The updated node", body = RotateNodeEnvelopeKeyResponse),
    (status = 400, description = "The node is archived, or on an archived filesystem: restore it first", body = mogh_error::Serror),
    (status = 403, description = "Needs file:update on the file", body = mogh_error::Serror),
    (status = 409, description = "A write committed in between: read it again and retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn rotate_node_envelope_key() {}

/// Rotate a filesystem node's envelope encryption key. Compare-and-swap
/// on the envelope it read: a content write (or re-key) committed in
/// between makes this fail with 409 rather than reverting it; retry.
/// An archived node, or a node on an archived filesystem, is a 400:
/// restore it first. Response: [RotateNodeEnvelopeKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RotateNodeEnvelopeKeyResponse)]
#[error(mogh_error::Error)]
pub struct RotateNodeEnvelopeKey {
  /// The node id
  pub id: NodeId,
  /// Whether to interpolate secrets into returned file contents.
  /// Contents that do not interpolate (eg. a placeholder naming a
  /// secret the environments do not hold) leave the answer
  /// without them (`data` null): the write itself succeeded.
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  #[serde(default)]
  pub environments: Vec<String>,
}

/// Response for [RotateNodeEnvelopeKey].
#[typeshare]
pub type RotateNodeEnvelopeKeyResponse = NodeEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/MoveNode",
  description = "Move a node",
  request_body(content = MoveNode),
  responses(
    (status = 200, description = "The moved node", body = MoveNodeResponse),
    (status = 400, description = "The node is archived, a folder would move into its own subtree, or it lands beyond 4096 bytes of path (a folder's deepest path below it included)", body = mogh_error::Serror),
    (status = 403, description = "Needs file:move and file:read on the node, and file:create covering where it lands (a folder's subtree included)", body = mogh_error::Serror),
    (status = 404, description = "No active destination filesystem or folder", body = mogh_error::Serror),
    (status = 409, description = "A race with another write of the tree: read it again and retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn move_node() {}

/// Move a filesystem node, including between filesystems. Response: [MoveNodeResponse].
///
/// Move a node to another folder, or another filesystem. Needs
/// `file:move` and `file:read` on the node, and `file:create`
/// covering where it lands, a folder's subtree included on both
/// sides (403): the move hands the node to the destination's
/// readers. A path entry naming the landing path alone, without
/// `/*`, does not cover a folder landing there. The landing path is
/// at most 4096 bytes ([MAX_NODE_PATH_BYTES](crate::entities::node::MAX_NODE_PATH_BYTES)),
/// a folder's deepest path below it included (400).
///
/// A move into another filesystem re-homes the whole subtree
/// (fresh inodes there) and re-wraps its file data under the
/// destination filesystem's encryption key, so the destination
/// reports no rotation remainder (`unrotated_nodes`). A
/// destination that has no key yet adopts the current default,
/// like its first file write would.
///
/// An archived node is not moved (400, restore it first), nor a
/// folder into its own subtree (400). Everything is checked under
/// the move's locks, so a concurrent write on the same part of the
/// tree is waited for and its result checked. Some such races are a
/// conflict (409): read the tree again and retry. For example a
/// node that another write moved to a different filesystem while
/// this request was in flight.
#[typeshare]
#[derive(Debug, Clone, Default, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(MoveNodeResponse)]
#[error(mogh_error::Error)]
pub struct MoveNode {
  /// The node id
  pub id: NodeId,
  /// Move the node onto this filesystem. It must exist and not be
  /// archived (404); passing the node's own filesystem is a plain
  /// reparent, keeping every inode in the subtree. Another
  /// filesystem needs `file:create` there and `file:read` on the
  /// node's own: the move hands the files to the destination's
  /// readers.
  pub filesystem: Option<FilesystemId>,
  /// The inode of the folder to move the node into, on the
  /// destination filesystem: unset, its root (inode 1), whatever
  /// folder the node is in now. Must be an active folder (404).
  /// `file:create` must cover the node's path under it (a folder's
  /// subtree included).
  pub parent: Option<U64>,
  /// Whether to interpolate secrets into returned file contents.
  /// Contents that do not interpolate (eg. a placeholder naming a
  /// secret the environments do not hold) leave the answer
  /// without them (`data` null): the write itself succeeded.
  pub interpolated: Option<bool>,
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  #[serde(default)]
  pub environments: Vec<String>,
}

/// Response for [MoveNode].
#[typeshare]
pub type MoveNodeResponse = NodeEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CopyNode",
  description = "Copy a node, recursively for folders.",
  request_body(content = CopyNode),
  responses(
    (status = 200, description = "The root of the copy", body = CopyNodeResponse),
    (status = 400, description = "An invalid name, an archived source, or a copy landing beyond 4096 bytes of path (a folder's deepest path below it included)", body = mogh_error::Serror),
    (status = 403, description = "Needs file:read on the source and file:create covering the copy's path (a folder's subtree included); a copied node holding a checkpoint retention other than 0: checkpoint:delete there too", body = mogh_error::Serror),
    (status = 404, description = "Failed to find node with given id", body = mogh_error::Serror),
    (status = 409, description = "A file of the source is under an encryption key awaiting initialization", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn copy_node() {}

/// Copy a node. Needs `file:read` on the source and `file:create`
/// covering where the copy lands, a folder's subtree included on
/// both sides (403; a path entry naming the landing path alone,
/// without `/*`, does not cover a folder's copy): a copy hands the
/// source's contents to the destination's readers. The copy's path
/// is at most 4096 bytes ([MAX_NODE_PATH_BYTES](crate::entities::node::MAX_NODE_PATH_BYTES)),
/// a folder's deepest path below it included (400). Each copy keeps
/// its source's own checkpoint retention: when one copied node holds
/// one other than `0`, the copy also needs `checkpoint:delete`
/// covering where it lands, a folder's subtree included (403).
/// Folders copy recursively with everything under
/// them, entirely server side, from a snapshot of the source tree
/// (a copy landing inside the tree is not picked up again). File
/// data is decrypted and re-encrypted per copy: envelopes bind to
/// node ids, so ciphertext cannot be shared between nodes. An
/// archived source (or one on an archived filesystem) is refused
/// (400, restore it first), and so is, with 409, a source holding a
/// file under an encryption key awaiting initialization, before
/// anything is copied. Not transactional: a failure part way leaves
/// the nodes copied so far in place. Response: [CopyNodeResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CopyNodeResponse)]
#[error(mogh_error::Error)]
pub struct CopyNode {
  /// The node id to copy
  pub id: NodeId,
  /// The name for the copy. Trimmed; it must be a single ordinary
  /// path component: not empty, not `.` or `..`, and without `/`
  /// or NUL characters (400). At most 255 bytes (400).
  pub name: String,
  /// The destination parent inode, on the node's filesystem.
  /// Default: the source node's parent (copy alongside).
  #[cfg_attr(feature = "utoipa", schema(minimum = 1))]
  pub parent: Option<U64>,
}

/// Response for [CopyNode].
#[typeshare]
pub type CopyNodeResponse = NodeEntity;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteNode",
  description = "Delete a node",
  request_body(content = DeleteNode),
  responses(
    (status = 200, description = "The deleted nodes", body = [NodeEntity]),
    (status = 400, description = "move_children: a parent that is no active folder, inside the folder, or where a child would land beyond 4096 bytes of path", body = mogh_error::Serror),
    (status = 403, description = "Needs file:delete on the node and its subtree (an archived node: file:purge; move_children: file:move, file:read and file:create at the destination, a child folder's subtree included)", body = mogh_error::Serror),
    (status = 404, description = "Node not found", body = mogh_error::Serror),
    (status = 409, description = "move_children raced a move of the folder: retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_node() {}

/// Delete a filesystem node. Needs `file:delete` on an active one
/// (a folder's subtree included). Response: [DeleteNodeResponse].
///
/// An active node is moved to the archive (folders take their whole
/// subtree along, unless `move_children` is passed, which is a move
/// of each child: `file:move` and `file:read` on them, and
/// `file:create` covering where they land, a child folder's
/// subtree included), from which it
/// can be restored ([RestoreNode]) or deleted again. Deleting an
/// already archived node removes it (and its subtree) permanently,
/// which needs `file:purge` on it (403 otherwise).
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteNodeResponse)]
#[error(mogh_error::Error)]
pub struct DeleteNode {
  /// The node id
  pub id: NodeId,
  /// Move the children of this node to another parent (an active
  /// folder on an active filesystem, else 404; an archived folder
  /// or a file is a 400) before archiving it. Otherwise, all
  /// children will be recursively deleted (archived along with
  /// it). Checked like a [MoveNode]: a parent inside the folder
  /// being deleted is a 400, and a race with a move of the folder
  /// may be a conflict (409, retry). The children land within the
  /// path limit, their deepest paths below them included (400, see
  /// [MoveNode]). Ignored when the node is already archived: its
  /// permanent delete takes the subtree.
  pub move_children: Option<U64>,
  /// Whether to interpolate secrets into returned file contents
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  #[serde(default)]
  pub environments: Vec<String>,
}

/// Response for [DeleteNode].
#[typeshare]
pub type DeleteNodeResponse = Vec<NodeEntity>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteNodes",
  description = "Batch delete many files / folders recursively.",
  request_body(content = BatchDeleteNodes),
  responses(
    (status = 200, description = "The deleted files / folders", body = [NodeEntity]),
    (status = 403, description = "Needs file:delete or file:purge", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_nodes() {}

/// Batch delete files / folders. Response: [BatchDeleteNodesResponse].
///
/// Note. Not compatible with 'move_children'.
///
/// Needs `file:delete` or `file:purge` (403 when neither is held
/// anywhere). Active ids on filesystems the client holds no
/// `file:delete` on are left out (check the response for what
/// actually deleted), and so are archived ids on filesystems it
/// holds no `file:purge` on. Any
/// other failure — an unknown id, or an active node on a
/// provider-managed filesystem — refuses the whole request before
/// anything is deleted.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteNodesResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteNodes {
  /// The node IDs
  pub ids: Vec<NodeId>,
  /// Whether to interpolate secrets into returned file contents
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  #[serde(default)]
  pub environments: Vec<String>,
}

/// Response for [BatchDeleteNodes].
#[typeshare]
pub type BatchDeleteNodesResponse = Vec<NodeEntity>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/RestoreNode",
  description = "Restore an archived node",
  request_body(content = RestoreNode),
  responses(
    (status = 200, description = "The restored nodes", body = [NodeEntity]),
    (status = 400, description = "The node is not archived, or a node it brings back would land beyond 4096 bytes of path", body = mogh_error::Serror),
    (status = 403, description = "Needs file:restore on the node by the path it comes back to, a folder's subtree included", body = mogh_error::Serror),
    (status = 404, description = "Node not found", body = mogh_error::Serror),
    (status = 409, description = "A descendant was purged, or the node moved to another filesystem, while the restore ran: retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn restore_node() {}

/// Restore an archived node, along with all its archived
/// descendants. Needs `file:restore` on the node by the path it
/// comes back to, a folder's subtree included (403).
/// Response: [RestoreNodeResponse].
///
/// If an active sibling took a restored node's name in the meantime,
/// the restored node is renamed with a ` (restored)` suffix (before
/// the file extension). If the parent folder no longer exists (or is
/// itself archived), the node is restored to the filesystem root.
/// The path checked is that one: the root, the ` (restored)` name.
/// Every node it brings back lands within 4096 bytes of path
/// ([MAX_NODE_PATH_BYTES](crate::entities::node::MAX_NODE_PATH_BYTES)), under the names they
/// take back (400, nothing restored). A descendant purged, or the
/// node moved to another filesystem, while the restore runs makes
/// it fail with 409; retry.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(RestoreNodeResponse)]
#[error(mogh_error::Error)]
pub struct RestoreNode {
  /// The node id
  pub id: NodeId,
  /// Whether to interpolate secrets into returned file contents
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  #[serde(default)]
  pub environments: Vec<String>,
}

/// Response for [RestoreNode].
#[typeshare]
pub type RestoreNodeResponse = Vec<NodeEntity>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchRestoreNodes",
  description = "Batch restore many archived nodes.",
  request_body(content = BatchRestoreNodes),
  responses(
    (status = 200, description = "The restored nodes", body = [NodeEntity]),
    (status = 400, description = "A node would come back beyond 4096 bytes of path: nothing restored", body = mogh_error::Serror),
    (status = 403, description = "Needs file:restore", body = mogh_error::Serror),
    (status = 409, description = "A node was purged, or moved to another filesystem, while the batch restored: nothing restored, retry", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_restore_nodes() {}

/// Batch restore archived nodes, each along with all its archived
/// descendants. Response: [BatchRestoreNodesResponse].
///
/// Needs `file:restore` (403 when it is held nowhere). Ids the
/// client may not restore are left out: on filesystems it holds no
/// `file:restore` on, or coming back (see [RestoreNode]) at a path
/// it holds none at (check the response for what actually
/// restored). An
/// unknown id, or one on a provider-managed
/// filesystem, refuses the whole request before anything is
/// restored. Restores then apply per id in order (see
/// [RestoreNode]), all or nothing: any failure rolls back the
/// whole batch. Unlike [RestoreNode], an id that is not archived
/// is skipped instead of an error — that covers overlapping
/// selections (a child restored along with an earlier id's
/// subtree) but also plain active nodes.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchRestoreNodesResponse)]
#[error(mogh_error::Error)]
pub struct BatchRestoreNodes {
  /// The node IDs
  pub ids: Vec<NodeId>,
  /// Whether to interpolate secrets into returned file contents
  #[serde(default)]
  pub interpolated: bool,
  /// The secret environments to interpolate, applied in order:
  /// later environments win on name collisions. Each is expanded
  /// to its ancestors first (root first, each environment kept
  /// once, where it first appears), so a child always wins over
  /// its ancestors, even one listed after it.
  /// The client must be granted every environment.
  #[serde(default)]
  pub environments: Vec<String>,
}

/// Response for [BatchRestoreNodes].
#[typeshare]
pub type BatchRestoreNodesResponse = Vec<NodeEntity>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/SyncFilesystemFiles",
  description = "Sync a filesystem folder to a declared set of files",
  request_body(content = SyncFilesystemFiles),
  responses(
    (status = 200, description = "The applied changes", body = SyncFilesystemFilesResponse),
    (status = 400, description = "Invalid file set (a path, a repeated path, a perm above 0o7777, a created path beyond 4096 bytes)", body = mogh_error::Serror),
    (status = 403, description = "Needs file:read at the folder, and below it file:create, file:update and file:delete (`delete_unlisted`) for what the sync changes", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn sync_filesystem_files() {}

/// One declared file of a [SyncFilesystemFiles] request.
#[typeshare]
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SyncFilesystemFile {
  /// The file's path relative to the request's folder,
  /// slash-joined: `conf/app.toml`. Every component is held to the
  /// node name rule exactly (no surrounding whitespace to trim):
  /// not empty, not `.` or `..`, without NUL characters, at most
  /// 255 bytes (400).
  pub path: String,
  /// The file contents, stored un-interpolated. Contents encrypt
  /// under the filesystem's encryption key.
  pub data: String,
  /// The file permission integer, usually represented as octal
  /// like 0o644, at most 0o7777 (400 above, nothing synced). Unset
  /// means the file default (delivered 0o600 by tmpfs mounts):
  /// syncing a file without a perm clears an explicit one.
  pub perm: Option<u16>,
  /// The file's interpolation mode. Unset means `Inherit` (from
  /// the filesystem option): syncing a file without a mode resets
  /// an explicit one.
  pub interpolation: Option<InterpolationMode>,
}

crate::redact::debug_redacting!(SyncFilesystemFile {
  path,
  data: secret,
  perm,
  interpolation,
});

/// Batch edit a filesystem folder to hold exactly the declared
/// files (the terraform folder sync). Response:
/// [SyncFilesystemFilesResponse].
///
/// The declared paths are relative to `path`, a folder which is
/// created (with its ancestors) when missing. Files new to the
/// folder are created, existing ones only written — and audited —
/// when their contents, perm or interpolation mode actually
/// changed; missing parent folders are created along the way, and
/// a node in the way of a declared path under the other kind (a
/// file where a folder is needed, or the reverse) is archived and
/// replaced. Nodes in the folder not named by the request are left
/// alone unless `delete_unlisted` is set, which deletes them with
/// the usual archive-before-delete semantics.
///
/// Needs `file:read` covering the target folder and everything
/// below it (403), then `file:create`, `file:update` and
/// `file:delete` covering it for what the sync adds, changes and
/// archives. Filesystems populated by a provider refuse the sync
/// (400): their files change through the source. Creates encrypt
/// under the filesystem's key, which must be usable before any
/// write (409 / 503, as at [CreateNode]).
///
/// The changes are written in chunks of up to 256 nodes, each in
/// one transaction: a failure part way keeps (and audits) the
/// chunks written before it, and the next sync applies what is
/// still missing.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(SyncFilesystemFilesResponse)]
#[error(mogh_error::Error)]
pub struct SyncFilesystemFiles {
  /// The filesystem ID. It must exist and not be archived: an
  /// archived filesystem takes no writes (404).
  pub filesystem: FilesystemId,
  /// The folder the files sync into, as a slash-joined path
  /// relative to the filesystem root. Empty (the default): the
  /// root itself. The folder and its ancestors are created when
  /// missing, and are never archived by `delete_unlisted`.
  #[serde(default)]
  pub path: String,
  /// The files the folder should hold. Paths must be unique, and
  /// no path may double as a folder of another (400). A path the
  /// sync creates, the folder's included, is at most 4096 bytes
  /// from the filesystem root
  /// ([MAX_NODE_PATH_BYTES](crate::entities::node::MAX_NODE_PATH_BYTES); 400, nothing synced); a
  /// file stored beyond it before the limit is still updated.
  pub files: Vec<SyncFilesystemFile>,
  /// Also delete nodes in the folder missing from `files`
  /// (archive-before-delete, topmost nodes only: archiving a
  /// folder takes its subtree along). Default: `false`, unlisted
  /// nodes are left alone.
  #[serde(default)]
  pub delete_unlisted: bool,
}

/// Response for [SyncFilesystemFiles]: the declared paths each
/// part of the edit touched, plus the topmost archived paths.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct SyncFilesystemFilesResponse {
  /// Files created by this sync.
  pub created: Vec<String>,
  /// Files whose contents, perm or interpolation mode changed.
  pub updated: Vec<String>,
  /// Topmost nodes deleted (or archived): unlisted nodes via
  /// `delete_unlisted`, and nodes replaced under the other kind.
  pub deleted: Vec<String>,
  /// Declared files left untouched: nothing changed.
  pub unchanged: Vec<String>,
}
