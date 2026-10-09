//! The inline credentials of the provider rows (secret, key and
//! filesystem providers): one decrypt for all of them.

use cicada_client::entities::typeid::ResourceId;
use mogh_encryption::Zeroizing;
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};

use crate::db::{
  query::{self, credential::ProviderTable},
  sql::id_uuid,
};

use super::{envelope::decrypt_string, keys::KEY_NOT_INITIALIZED};

/// The provider's decrypted inline credential, None when it has
/// none stored. The envelope is read together with the key it
/// rests under ([credential_with_key](query::credential::credential_with_key)),
/// never taken from a provider record read before: a credential
/// moved onto another key since (an Update*ProviderEncryptionKey,
/// a key-wide rotation) would otherwise be opened with the key it
/// left, and fail. Decrypted with the provider id as associated
/// data.
///
/// A key awaiting initialization is a 409 whose cause is
/// [KEY_NOT_INITIALIZED] (so `is_not_initialized` sees it), like a
/// local secret under such a key: initializing the key is what
/// resolves it. A key failing to load otherwise answers with its
/// key-usable status (an unreachable KMS: 503).
pub async fn provider_credential<T: ResourceId>(
  table: ProviderTable,
  id: &T,
) -> mogh_error::Result<Option<Zeroizing<String>>> {
  let (key, data) =
    query::credential::credential_with_key(table, id_uuid(id)?)
      .await?;
  let Some(data) = data else {
    return Ok(None);
  };
  let key = key
    .context("The inline credential rests under no encryption key")?;
  if let Some(credential) =
    decrypt_string(&key.0, data, &id.id_str()).await?
  {
    return Ok(Some(credential));
  }
  // Named, not just the id: the admin's to initialize.
  let name = query::encryption_key::get_encryption_key(&key.0)
    .await
    .map(|key| key.name)
    .unwrap_or(key.0);
  Err(
    anyhow!(KEY_NOT_INITIALIZED)
      .context(format!(
        "Encryption key '{name}' awaits initialization: the inline \
        credential resting under it cannot be read"
      ))
      .status_code(StatusCode::CONFLICT),
  )
}
