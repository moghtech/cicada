//! Node queries, by concern:
//!
//! - [crud]: reads and lookups, the creates of single nodes, their
//!   metadata updates (UpdateNode), and the checks keeping writes
//!   to active nodes.
//! - [data]: the writes of a node's contents (its data envelope).
//! - [reconciler]: the batched writes of the reconcilers (the
//!   filesystem provider syncs and the folder sync).
//! - [tree]: the lock order of the node tree, moves, and the locked
//!   subtree walks.
//! - [archive]: archiving and purging, the archive listing, and
//!   restores.
//!
//! What the submodules make public is re-exported here, so callers
//! name it `query::node::…`.

mod archive;
mod crud;
mod data;
mod reconciler;
mod tree;

pub use archive::*;
pub use crud::*;
pub use data::*;
pub use reconciler::*;
pub use tree::*;
