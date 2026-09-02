use cicada_client::{
  api::{
    read::{FindNode, ListNodes},
    write::{
      CreateNode, DeleteNode, UpdateNode, UpdateNodeData,
      UpdateNodeDataBytes,
    },
  },
  entities::node::NodeKind,
};
use fuser::*;

use crate::filesystem::fuse::FuseFs;

/// The errno for a failed Core request: ENOTCONN when Core is
/// unreachable — instant over the websocket (requests fail fast
/// while the link is down), after the connect timeout over http —
/// otherwise the operation's own fallback.
fn errno_for(e: &anyhow::Error, fallback: Errno) -> Errno {
  if crate::api::core_unreachable(e) {
    Errno::ENOTCONN
  } else {
    fallback
  }
}

impl Filesystem for FuseFs {
  fn init(
    &mut self,
    _req: &Request,
    _config: &mut KernelConfig,
  ) -> std::io::Result<()> {
    // The kernel session is up: the filesystem is being served.
    self.ready.ready();
    Ok(())
  }

  fn access(
    &self,
    req: &Request,
    _ino: INodeNo,
    _mask: AccessFlags,
    reply: ReplyEmpty,
  ) {
    trace!("GOT ACCESS FROM UID: {}", req.uid());
    if self.check_access(req, false) {
      reply.ok();
    } else {
      debug!("DENY ACCESS to {}", req.uid());
      reply.error(Errno::EACCES);
    }
  }

  // ======
  //  READ
  // ======

  fn readdir(
    &self,
    req: &fuser::Request,
    INodeNo(ino): INodeNo,
    _fh: FileHandle,
    offset: u64,
    mut reply: fuser::ReplyDirectory,
  ) {
    if !self.check_access(req, false) {
      debug!("DENY READDIR to {}", req.uid());
      reply.error(Errno::EACCES);
      return;
    }
    let ino = if ino == 1 { self.root.ino.0 } else { ino };
    let nodes = match self.api.read(ListNodes {
      filesystem: self.filesystem.clone(),
      parent: ino,
      // limit 0 ensures the full list
      terms: Vec::new(),
      limit: Some(0),
      page: None,
    }) {
      Ok(node) => node,
      Err(e) => {
        debug!(
          "READDIR FAILED: Could not list children nodes | inode: {ino} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::ENOENT));
        return;
      }
    };

    let mut entries = vec![
      (ino, FileType::Directory, "."),
      (ino, FileType::Directory, ".."),
    ];

    entries.extend(nodes.iter().map(|node| {
      let kind = match node.kind {
        NodeKind::Folder => FileType::Directory,
        NodeKind::File => FileType::RegularFile,
      };
      (node.inode, kind, node.name.as_str())
    }));

    for (i, (ino, kind, name)) in
      entries.into_iter().enumerate().skip(offset as usize)
    {
      // i + 1 means the index of the next entry
      if reply.add(INodeNo(ino), (i + 1) as u64, kind, name) {
        break;
      }
    }

    reply.ok();
  }

  fn lookup(
    &self,
    req: &fuser::Request,
    INodeNo(parent): INodeNo,
    name: &std::ffi::OsStr,
    reply: fuser::ReplyEntry,
  ) {
    if !self.check_access(req, false) {
      debug!("DENY LOOKUP to {}", req.uid());
      reply.error(Errno::EACCES);
      return;
    }
    let parent = if parent == 1 { self.root.ino.0 } else { parent };
    let Some(name) = name.to_str() else {
      debug!("LOOKUP FAILED: Name {name:?} is not valid UTF-8");
      reply.error(Errno::ENOENT);
      return;
    };
    let attr = match self.api.read(FindNode::with_parent_name(
      self.filesystem.clone(),
      parent,
      name,
      true,
      self.environments.clone(),
    )) {
      Ok(node) => self.node_to_file_attr(node),
      Err(e) => {
        debug!(
          "LOOKUP FAILED: Could not find node | Parent: {parent} | Name: {name} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::ENOENT));
        return;
      }
    };
    reply.entry(&FuseFs::TTL, &attr, self.generation);
  }

  fn getattr(
    &self,
    req: &fuser::Request,
    INodeNo(ino): INodeNo,
    _fh: Option<FileHandle>,
    reply: fuser::ReplyAttr,
  ) {
    if !self.check_access(req, false) {
      debug!("DENY GETATTR to {}", req.uid());
      reply.error(Errno::EACCES);
      return;
    }
    let ino = if ino == 1 { self.root.ino.0 } else { ino };
    // handle root case
    if ino == 1 {
      reply.attr(&FuseFs::TTL, &self.root);
      return;
    }
    let attr = match self.api.read(FindNode::with_inode(
      self.filesystem.clone(),
      ino,
      true,
      self.environments.clone(),
    )) {
      Ok(node) => self.node_to_file_attr(node),
      Err(e) => {
        debug!(
          "GETATTR FAILED: Could not find node | inode: {ino} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::ENOENT));
        return;
      }
    };
    reply.attr(&FuseFs::TTL, &attr);
  }

  fn read(
    &self,
    req: &fuser::Request,
    INodeNo(ino): INodeNo,
    _fh: FileHandle,
    offset: u64,
    size: u32,
    _flags: OpenFlags,
    _lock_owner: Option<LockOwner>,
    reply: fuser::ReplyData,
  ) {
    if !self.check_access(req, false) {
      debug!("DENY READ to {}", req.uid());
      reply.error(Errno::EACCES);
      return;
    }
    let ino = if ino == 1 { self.root.ino.0 } else { ino };
    // Root inode has no data
    if ino == 1 {
      reply.error(Errno::ENOENT);
      return;
    }
    let node = match self.api.read(FindNode::with_inode(
      self.filesystem.clone(),
      ino,
      true,
      self.environments.clone(),
    )) {
      Ok(node) => node,
      Err(e) => {
        debug!(
          "READ FAILED: Could not find node | inode: {ino} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::ENOENT));
        return;
      }
    };
    match node.data {
      Some(data) => {
        // Reply with exactly the requested range. The kernel reads
        // in chunks, so replying with the full contents corrupts
        // any read at a nonzero offset.
        let bytes = data.as_bytes();
        let start = offset.min(bytes.len() as u64) as usize;
        let end = offset
          .saturating_add(size as u64)
          .min(bytes.len() as u64) as usize;
        reply.data(&bytes[start..end]);
      }
      None => {
        error!("READ FAILED: No data found for node | inode: {ino}");
        reply.error(Errno::ENOENT);
      }
    }
  }

  fn open(
    &self,
    req: &fuser::Request,
    INodeNo(ino): INodeNo,
    _flags: OpenFlags,
    reply: ReplyOpen,
  ) {
    if !self.check_access(req, false) {
      debug!("DENY OPEN to {}", req.uid());
      reply.error(Errno::EACCES);
      return;
    }
    let ino = if ino == 1 { self.root.ino.0 } else { ino };
    // Root inode
    if ino == 1 {
      reply.opened(FileHandle(0), FopenFlags::empty());
      return;
    }
    // Verify the node exists
    match self.api.read(FindNode::with_inode(
      self.filesystem.clone(),
      ino,
      true,
      self.environments.clone(),
    )) {
      Ok(_) => reply.opened(FileHandle(0), FopenFlags::empty()),
      Err(e) => {
        debug!(
          "OPEN FAILED: Could not find node | inode: {ino} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::ENOENT));
      }
    }
  }

  // =======
  // WRITE
  // =======

  fn create(
    &self,
    req: &fuser::Request,
    INodeNo(parent): INodeNo,
    name: &std::ffi::OsStr,
    mode: u32,
    _umask: u32,
    _flags: i32,
    reply: ReplyCreate,
  ) {
    if !self.check_access(req, true) {
      debug!("DENY CREATE to {}", req.uid());
      reply.error(Errno::EACCES);
      return;
    }
    let parent = if parent == 1 { self.root.ino.0 } else { parent };
    let Some(name) = name.to_str() else {
      debug!("CREATE FAILED: Name {name:?} is not valid UTF-8");
      reply.error(Errno::EINVAL);
      return;
    };
    let perm = (mode & 0o7777) as u16;
    match self.api.write(CreateNode {
      filesystem: self.filesystem.clone(),
      parent,
      name: name.to_string(),
      perm: Some(perm),
      kind: NodeKind::File,
      data: Some(String::new()),
      interpolated: self.interpolated,
      environments: self.environments.clone(),
      ..Default::default()
    }) {
      Ok(node) => {
        let attr = self.node_to_file_attr(node);
        reply.created(
          &FuseFs::TTL,
          &attr,
          self.generation,
          FileHandle(0),
          FopenFlags::empty(),
        );
      }
      Err(e) => {
        error!(
          "CREATE FAILED: Could not create node | parent: {parent} | name: {name} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::EIO));
      }
    }
  }

  fn mkdir(
    &self,
    req: &fuser::Request,
    INodeNo(parent): INodeNo,
    name: &std::ffi::OsStr,
    mode: u32,
    _umask: u32,
    reply: fuser::ReplyEntry,
  ) {
    if !self.check_access(req, true) {
      debug!("DENY MKDIR to {}", req.uid());
      reply.error(Errno::EACCES);
      return;
    }
    let parent = if parent == 1 { self.root.ino.0 } else { parent };
    let Some(name) = name.to_str() else {
      debug!("MKDIR FAILED: Name {name:?} is not valid UTF-8");
      reply.error(Errno::EINVAL);
      return;
    };
    let perm = (mode & 0o7777) as u16;
    match self.api.write(CreateNode {
      filesystem: self.filesystem.clone(),
      parent,
      name: name.to_string(),
      perm: Some(perm),
      kind: NodeKind::Folder,
      interpolated: self.interpolated,
      environments: self.environments.clone(),
      ..Default::default()
    }) {
      Ok(node) => {
        let attr = self.node_to_file_attr(node);
        reply.entry(&FuseFs::TTL, &attr, self.generation);
      }
      Err(e) => {
        error!(
          "MKDIR FAILED: Could not create folder | parent: {parent} | name: {name} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::EIO));
      }
    }
  }

  fn write(
    &self,
    req: &fuser::Request,
    INodeNo(ino): INodeNo,
    _fh: FileHandle,
    offset: u64,
    data: &[u8],
    _write_flags: WriteFlags,
    _flags: OpenFlags,
    _lock_owner: Option<LockOwner>,
    reply: ReplyWrite,
  ) {
    if !self.check_access(req, true) {
      debug!("DENY WRITE to {}", req.uid());
      reply.error(Errno::EACCES);
      return;
    }
    let ino = if ino == 1 { self.root.ino.0 } else { ino };

    match self.api.write(UpdateNodeDataBytes {
      filesystem: self.filesystem.clone(),
      inode: ino,
      data: data.to_vec(),
      offset,
      interpolated: self.interpolated,
      environments: self.environments.clone(),
      ..Default::default()
    }) {
      Ok(_) => reply.written(data.len() as u32),
      Err(e) => {
        error!(
          "WRITE FAILED: Could not update node data | inode: {ino} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::EIO));
      }
    }
  }

  fn setattr(
    &self,
    req: &fuser::Request,
    INodeNo(ino): INodeNo,
    mode: Option<u32>,
    _uid: Option<u32>,
    _gid: Option<u32>,
    size: Option<u64>,
    _atime: Option<fuser::TimeOrNow>,
    _mtime: Option<fuser::TimeOrNow>,
    _ctime: Option<std::time::SystemTime>,
    _fh: Option<FileHandle>,
    _crtime: Option<std::time::SystemTime>,
    _chgtime: Option<std::time::SystemTime>,
    _bkuptime: Option<std::time::SystemTime>,
    _flags: Option<fuser::BsdFileFlags>,
    reply: fuser::ReplyAttr,
  ) {
    if !self.check_access(req, true) {
      debug!("DENY SETATTR to {}", req.uid());
      reply.error(Errno::EACCES);
      return;
    }
    let ino = if ino == 1 { self.root.ino.0 } else { ino };
    if ino == 1 {
      reply.attr(&FuseFs::TTL, &self.root);
      return;
    }

    let node = match self.api.read(FindNode::with_inode(
      self.filesystem.clone(),
      ino,
      true,
      self.environments.clone(),
    )) {
      Ok(node) => node,
      Err(e) => {
        debug!(
          "SETATTR FAILED: Could not find node | inode: {ino} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::ENOENT));
        return;
      }
    };

    // Handle permission change
    let perm = mode.map(|m| (m & 0o7777) as u16);
    if perm.is_some()
      && let Err(e) = self.api.write(UpdateNode {
        id: node.id.clone(),
        perm,
        ..Default::default()
      })
    {
      error!(
        "SETATTR FAILED: Could not update permissions | inode: {ino} | {e:#}"
      );
      reply.error(errno_for(&e, Errno::EIO));
      return;
    }

    // Handle truncate
    if let Some(new_size) = size {
      let mut current = node.data.unwrap_or_default().into_bytes();
      current.truncate(new_size as usize);
      let truncated = match String::from_utf8(current) {
        Ok(s) => s,
        Err(_) => {
          debug!(
            "SETATTR FAILED: Truncated data is not valid UTF-8 | inode: {ino}"
          );
          reply.error(Errno::EINVAL);
          return;
        }
      };
      match self.api.write(UpdateNodeData {
        id: node.id.clone(),
        data: truncated,
        interpolated: self.interpolated,
        environments: self.environments.clone(),
        ..Default::default()
      }) {
        Ok(node) => {
          let attr = self.node_to_file_attr(node);
          reply.attr(&FuseFs::TTL, &attr);
          return;
        }
        Err(e) => {
          error!(
            "SETATTR FAILED: Could not truncate node | inode: {ino} | {e:#}"
          );
          reply.error(errno_for(&e, Errno::EIO));
          return;
        }
      }
    }

    // Re-read updated node for the response
    match self.api.read(FindNode::with_inode(
      self.filesystem.clone(),
      ino,
      true,
      self.environments.clone(),
    )) {
      Ok(node) => {
        let attr = self.node_to_file_attr(node);
        reply.attr(&FuseFs::TTL, &attr);
      }
      Err(e) => {
        error!(
          "SETATTR FAILED: Could not re-read node | inode: {ino} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::EIO));
      }
    }
  }

  // ========
  // DELETE
  // ========

  fn unlink(
    &self,
    req: &fuser::Request,
    INodeNo(parent): INodeNo,
    name: &std::ffi::OsStr,
    reply: fuser::ReplyEmpty,
  ) {
    if !self.check_access(req, true) {
      debug!("DENY UNLINK to {}", req.uid());
      reply.error(Errno::EACCES);
      return;
    }
    let parent = if parent == 1 { self.root.ino.0 } else { parent };
    let Some(name) = name.to_str() else {
      debug!("UNLINK FAILED: Name {name:?} is not valid UTF-8");
      reply.error(Errno::EINVAL);
      return;
    };
    let node = match self.api.read(FindNode::with_parent_name(
      self.filesystem.clone(),
      parent,
      name,
      true,
      self.environments.clone(),
    )) {
      Ok(node) => node,
      Err(e) => {
        debug!(
          "UNLINK FAILED: Could not find node | parent: {parent} | name: {name} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::ENOENT));
        return;
      }
    };
    match self.api.write(DeleteNode {
      id: node.id,
      move_children: None,
      interpolated: self.interpolated,
      environments: self.environments.clone(),
    }) {
      Ok(_) => reply.ok(),
      Err(e) => {
        error!(
          "UNLINK FAILED: Could not delete node | parent: {parent} | name: {name} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::EIO));
      }
    }
  }

  fn rmdir(
    &self,
    req: &fuser::Request,
    INodeNo(parent): INodeNo,
    name: &std::ffi::OsStr,
    reply: fuser::ReplyEmpty,
  ) {
    if !self.check_access(req, true) {
      debug!("DENY RMDIR to {}", req.uid());
      reply.error(Errno::EACCES);
      return;
    }
    let parent = if parent == 1 { self.root.ino.0 } else { parent };
    let Some(name) = name.to_str() else {
      debug!("RMDIR FAILED: Name {name:?} is not valid UTF-8");
      reply.error(Errno::EINVAL);
      return;
    };
    let node = match self.api.read(FindNode::with_parent_name(
      self.filesystem.clone(),
      parent,
      name,
      true,
      self.environments.clone(),
    )) {
      Ok(node) => node,
      Err(e) => {
        debug!(
          "RMDIR FAILED: Could not find node | parent: {parent} | name: {name} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::ENOENT));
        return;
      }
    };
    match self.api.write(DeleteNode {
      id: node.id,
      move_children: None,
      interpolated: self.interpolated,
      environments: self.environments.clone(),
    }) {
      Ok(_) => reply.ok(),
      Err(e) => {
        error!(
          "RMDIR FAILED: Could not delete node | parent: {parent} | name: {name} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::EIO));
      }
    }
  }

  fn rename(
    &self,
    req: &fuser::Request,
    INodeNo(parent): INodeNo,
    name: &std::ffi::OsStr,
    INodeNo(newparent): INodeNo,
    newname: &std::ffi::OsStr,
    _flags: RenameFlags,
    reply: fuser::ReplyEmpty,
  ) {
    if !self.check_access(req, true) {
      debug!("DENY RENAME to {}", req.uid());
      reply.error(Errno::EACCES);
      return;
    }
    let parent = if parent == 1 { self.root.ino.0 } else { parent };
    let Some(name) = name.to_str() else {
      debug!("RENAME FAILED: Name {name:?} is not valid UTF-8");
      reply.error(Errno::EINVAL);
      return;
    };
    let Some(newname) = newname.to_str() else {
      debug!(
        "RENAME FAILED: New name {newname:?} is not valid UTF-8"
      );
      reply.error(Errno::EINVAL);
      return;
    };
    let node = match self.api.read(FindNode::with_parent_name(
      self.filesystem.clone(),
      parent,
      name,
      true,
      self.environments.clone(),
    )) {
      Ok(node) => node,
      Err(e) => {
        debug!(
          "RENAME FAILED: Could not find node | parent: {parent} | name: {name} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::ENOENT));
        return;
      }
    };
    let new_parent = if newparent != parent {
      Some(newparent)
    } else {
      None
    };
    let new_name = if newname != name {
      Some(newname.to_string())
    } else {
      None
    };
    match self.api.write(UpdateNode {
      id: node.id,
      parent: new_parent,
      name: new_name,
      ..Default::default()
    }) {
      Ok(_) => reply.ok(),
      Err(e) => {
        error!(
          "RENAME FAILED: Could not rename node | parent: {parent} | name: {name} | {e:#}"
        );
        reply.error(errno_for(&e, Errno::EIO));
      }
    }
  }
}
