//! Envelope encryption of entity data under a master key:
//! encrypt, decrypt, and the two envelope rewraps (onto another
//! master key; with a fresh data key).

use cicada_client::entities::EncryptedData;
use mogh_encryption::{
  AssociatedData, EnvelopeEncryptedData, xchacha20poly1305,
};
use mogh_error::anyhow::Context as _;

use super::keys::{encryption_keys, is_not_initialized};

pub async fn encrypt_data<A: AssociatedData>(
  encryption_key_id: &str,
  data: &[u8],
  associated_data: &A,
) -> mogh_error::Result<EncryptedData> {
  let master_key =
    encryption_keys().get_or_insert(encryption_key_id).await?;
  let EnvelopeEncryptedData { key, data } =
    xchacha20poly1305::EncryptionProvider::default()
      .envelope_encrypt(data, master_key, associated_data)?;
  Ok(EncryptedData {
    key: key.data,
    key_nonce: key.nonce,
    data: data.data,
    data_nonce: data.nonce,
  })
}

/// If Err, the key failed to load or decryption failed.
/// If None, the encryption key awaits initialization.
pub async fn decrypt_data<A: AssociatedData, T: TryFrom<Vec<u8>>>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
) -> mogh_error::Result<Option<T>>
where
  T::Error: Send + Sync + std::error::Error + 'static,
{
  let master_key =
    match encryption_keys().get_or_insert(encryption_key_id).await {
      Ok(master_key) => master_key,
      // A key awaiting initialization (Memory kind, or a remote key
      // whose Memory bootstrap awaits initialization) reads as
      // absent data. Any other load failure (unreachable KMS, bad
      // key file) is a real error: silently empty data would look
      // like data loss.
      Err(e) if is_not_initialized(&e) => return Ok(None),
      Err(e) => {
        return Err(
          e.error.context("Failed to load encryption key").into(),
        );
      }
    };
  let data = EnvelopeEncryptedData {
    key: mogh_encryption::EncryptedData {
      data: data.key,
      nonce: data.key_nonce,
    },
    data: mogh_encryption::EncryptedData {
      data: data.data,
      nonce: data.data_nonce,
    },
  };
  let data = xchacha20poly1305::envelope_decrypt(
    &data,
    master_key,
    associated_data,
  )?;
  let data = data
    .try_into()
    .context("Failed to convert data from bytes")?;
  Ok(Some(data))
}

/// Re-encrypts the envelope keys using new master. Does not re-encrypt the data itself, so its cheap.
pub async fn rotate_encryption_key<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
  new_encryption_key_id: &str,
) -> mogh_error::Result<EncryptedData> {
  let old_master_key =
    encryption_keys().get_or_insert(encryption_key_id).await?;
  let new_master_key = encryption_keys()
    .get_or_insert(new_encryption_key_id)
    .await?;
  // Decrypt just the envelope keys using old master
  let key = xchacha20poly1305::decrypt(
    &mogh_encryption::EncryptedData {
      data: data.key,
      nonce: data.key_nonce,
    },
    old_master_key,
    associated_data,
  )?;
  let mogh_encryption::EncryptedData {
    data: key,
    nonce: key_nonce,
  } = xchacha20poly1305::EncryptionProvider::default().encrypt(
    &key,
    new_master_key,
    associated_data,
  )?;
  Ok(EncryptedData {
    key,
    key_nonce,
    data: data.data,
    data_nonce: data.data_nonce,
  })
}

/// Decrypts data, regenerates envelope key, re-encrypts
pub async fn rotate_envelope_key<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
) -> mogh_error::Result<EncryptedData> {
  let data = decrypt_data::<A, Vec<u8>>(
    encryption_key_id,
    data,
    associated_data,
  )
  .await?
  .context("Cannot rotate envelope key without master key")?;
  encrypt_data(encryption_key_id, &data, associated_data).await
}
