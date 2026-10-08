//! Core's own row types: the database rows holding what no api
//! request returns (password hashes, TOTP envelopes, encrypted
//! data). The api returns the entities and list items of
//! `cicada_client::entities` instead, so these are neither in the
//! client crate nor typeshared nor in the OpenAPI schema.
//! [row](crate::db::row) maps the Postgres rows onto them.

mod checkpoint;
mod node;
mod secret;
mod user;

pub use checkpoint::CheckpointRecord;
pub use node::NodeRecord;
pub use secret::SecretRecord;
pub use user::UserRecord;
