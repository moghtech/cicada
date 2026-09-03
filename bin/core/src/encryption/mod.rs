//! Application level encryption: master keys ([keys]), the data
//! envelopes under them ([envelope]), the entity decrypt helpers
//! ([entities]) and the key rotations ([rotation]). Everything is
//! re-exported here, so callers use `crate::encryption::*` paths.

mod entities;
mod envelope;
pub mod key_provider;
mod keys;
mod rotation;

pub use entities::*;
pub use envelope::*;
pub use keys::*;
pub use rotation::*;
