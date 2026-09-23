//! Envelope encryption of entity data under a master key:
//! encrypt, decrypt, and the two envelope rewraps (onto another
//! master key; with a fresh data key).
//!
//! Decrypted plaintext comes back in [Zeroizing] buffers, wiped
//! when dropped: keep it wrapped through every intermediate step
//! and only [into_plain] it where it becomes an api response.

use cicada_client::entities::EncryptedData;
use mogh_encryption::{
  AssociatedData, EnvelopeEncryptedData, Zeroizing, aead,
};
use mogh_error::{
  AddStatusCodeError as _,
  anyhow::{Context as _, anyhow},
};

use super::keys::{encryption_keys, is_not_initialized};

pub async fn encrypt_data<A: AssociatedData>(
  encryption_key_id: &str,
  data: &[u8],
  associated_data: &A,
) -> mogh_error::Result<EncryptedData> {
  let master =
    encryption_keys().get_or_insert(encryption_key_id).await?;
  let EnvelopeEncryptedData { key, data } = aead::envelope_encrypt(
    data,
    &master.key,
    associated_data,
    master.cipher,
  )?;
  Ok(EncryptedData {
    key: key.data,
    key_nonce: key.nonce,
    data: data.data,
    data_nonce: data.nonce,
  })
}

/// If Err, the key failed to load or decryption failed.
/// If None, the encryption key awaits initialization.
pub async fn decrypt_data<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
) -> mogh_error::Result<Option<Zeroizing<Vec<u8>>>> {
  let master =
    match encryption_keys().get_or_insert(encryption_key_id).await {
      Ok(master) => master,
      // A key awaiting initialization (Memory kind, or a remote key
      // whose Memory bootstrap awaits initialization) reads as
      // absent data. Any other load failure (unreachable KMS, bad
      // key file) is a real error: silently empty data would look
      // like data loss.
      Err(e) if is_not_initialized(&e) => return Ok(None),
      // Keeping the status: an archived key is a 409.
      Err(e) => {
        return Err(
          e.error
            .context("Failed to load encryption key")
            .status_code(e.status),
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
  let data =
    aead::envelope_decrypt(&data, &master.key, associated_data)?;
  Ok(Some(data))
}

/// [decrypt_data] for text: the plaintext as a string, wiped on
/// drop like the bytes.
pub async fn decrypt_string<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
) -> mogh_error::Result<Option<Zeroizing<String>>> {
  let Some(bytes) =
    decrypt_data(encryption_key_id, data, associated_data).await?
  else {
    return Ok(None);
  };
  // Checked in place: `String::from_utf8` would hand the bytes to
  // an error value that is never wiped.
  let text = std::str::from_utf8(&bytes)
    .map_err(|_| anyhow!("Decrypted data is not valid UTF-8"))?;
  Ok(Some(Zeroizing::new(text.to_string())))
}

/// Hand a decrypted string over to an api response: the buffer
/// moves out unwiped, since the response owns it from here (the
/// serialized body is beyond reach anyway). The one place wrapped
/// plaintext is unwrapped; do not use it to skip the wrapping.
pub fn into_plain(mut data: Zeroizing<String>) -> String {
  std::mem::take(&mut *data)
}

/// Re-encrypts the envelope keys using new master. Does not re-encrypt the data itself, so its cheap.
pub async fn rotate_encryption_key<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
  new_encryption_key_id: &str,
) -> mogh_error::Result<EncryptedData> {
  let old_master =
    encryption_keys().get_or_insert(encryption_key_id).await?;
  let new_master = encryption_keys()
    .get_or_insert(new_encryption_key_id)
    .await?;
  // Decrypt just the envelope keys using old master
  let key = aead::decrypt(
    &mogh_encryption::EncryptedData {
      data: data.key,
      nonce: data.key_nonce,
    },
    &old_master.key,
    associated_data,
  )?;
  // Rewrapped with the new master's cipher; the data layer keeps
  // the cipher it was written with.
  let mogh_encryption::EncryptedData {
    data: key,
    nonce: key_nonce,
  } = aead::encrypt(
    &key,
    &new_master.key,
    associated_data,
    new_master.cipher,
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
  let data = decrypt_data(encryption_key_id, data, associated_data)
    .await?
    .context("Cannot rotate envelope key without master key")?;
  encrypt_data(encryption_key_id, &data, associated_data).await
}
