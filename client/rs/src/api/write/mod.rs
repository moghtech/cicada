use mogh_resolver::HasResponse;

#[cfg(feature = "utoipa")]
pub mod openapi;

mod api_key;
mod api_token;
mod checkpoint;
mod device;
mod encryption_key;
mod environment;
mod filesystem;
mod filesystem_provider;
mod key_provider;
mod login_provider;
mod node;
mod onboarding_key;
mod policy;
mod recovery_key;
mod secret;
mod secret_mapping;
mod secret_provider;
mod signing_key;
mod user;

pub use api_key::*;
pub use api_token::*;
pub use checkpoint::*;
pub use device::*;
pub use encryption_key::*;
pub use environment::*;
pub use filesystem::*;
pub use filesystem_provider::*;
pub use key_provider::*;
pub use login_provider::*;
pub use node::*;
pub use onboarding_key::*;
pub use policy::*;
pub use recovery_key::*;
pub use secret::*;
pub use secret_mapping::*;
pub use secret_provider::*;
pub use signing_key::*;
pub use user::*;

//
pub trait CicadaWriteRequest: HasResponse {}
