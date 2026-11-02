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
mod login_provider;
mod trusted_issuer;
mod node;
mod onboarding_key;
mod policy;
mod provider;
mod recovery_key;
mod role;
mod secret;
mod secret_mapping;
mod signing_key;
mod user;

pub use api_key::*;
pub use api_token::*;
pub use checkpoint::*;
pub use device::*;
pub use encryption_key::*;
pub use environment::*;
pub use filesystem::*;
pub use login_provider::*;
pub use trusted_issuer::*;
pub use node::*;
pub use onboarding_key::*;
pub use policy::*;
pub use provider::*;
pub use recovery_key::*;
pub use role::*;
pub use secret::*;
pub use secret_mapping::*;
pub use signing_key::*;
pub use user::*;

//
pub trait CicadaWriteRequest: HasResponse {}
