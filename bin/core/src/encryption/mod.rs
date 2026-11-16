//! Application level encryption: master keys ([keys]), the data
//! envelopes under them ([envelope]), the entity decrypt helpers
//! ([entities]), the providers' inline credentials ([credential]),
//! the key rotations ([rotation]), the cipher conversions
//! ([conversion]), the sealing of app secrets under the app key
//! ([app]), the shares of Split keys ([split]) and the first key of
//! a new install ([first_key]). The
//! public surface is re-exported here explicitly, so callers use
//! `crate::encryption::<item>` paths; add to the lists below when a
//! new item needs to be reachable from outside the module.

mod app;
mod conversion;
mod credential;
mod entities;
mod envelope;
mod first_key;
mod keys;
mod rotation;
mod split;

pub use app::{
  seal_app_secret, seal_login_provider_secret,
  seal_trusted_issuer_secret,
};
pub use conversion::convert_key_contents;
pub use credential::provider_credential;
pub use entities::decrypt_secret_value;
pub use entities::{
  Interpolation, decrypt_checkpoint, decrypt_checkpoints_lossy,
  decrypt_node, decrypt_nodes_lossy, decrypt_secret,
  decrypt_secrets_lossy, encrypt_checkpoint, read_node, read_secret,
  strict_secret_value,
};
#[cfg(test)]
pub(crate) use envelope::rewrap_data_key;
pub use envelope::{
  decrypt_data, decrypt_string, encrypt_data, into_plain,
  rotate_encryption_key, rotate_envelope_key,
};
pub(crate) use envelope::{envelope_of, stored};
pub use first_key::create_first_key_on_startup;
#[cfg(test)]
pub(crate) use first_key::{FIRST_KEY_NAME, create_first_key};
pub use keys::{
  LoadedKey, adopt_existing_key, convert_encryption_key,
  encryption_key_entities, encryption_key_entity, encryption_keys,
  initialize_encryption_keys, is_not_initialized, load_error_status,
  new_verification, read_key_file, read_or_create_key_file,
  resolve_key_path, set_self_loading, usable_encryption_key,
  verify_key_loads, verify_master_key,
};
pub(crate) use rotation::move_provider_credential;
#[cfg(test)]
pub(crate) use rotation::rotate_key_contents;
#[cfg(test)]
pub(crate) use rotation::{
  move_listed_app_secrets, set_test_page_size, store_moved_credential,
};
pub use rotation::{
  rotate_app_secrets_onto_key, rotate_environment_encryption_key,
  rotate_filesystem_encryption_key, rotate_key_contents_checked,
  rotate_secret_onto_key, rotate_subtree_onto_key,
};
pub use split::{MAX_PARTS, MIN_PARTS, seal as seal_split_key};
