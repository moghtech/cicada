//! Envelope encryption of entity data under a master key:
//! encrypt, decrypt, the two envelope rewraps (onto another
//! master key; with a fresh data key), and the cipher conversions
//! (both layers, or the data key alone, encrypted again with a given
//! cipher on the same master key).
//!
//! Decrypted plaintext comes back in [Zeroizing] buffers, wiped
//! when dropped: keep it wrapped through every intermediate step
//! and only [into_plain] it where it becomes an api response.

use cicada_client::entities::EncryptedData;
use mogh_encryption::{
  AssociatedData, Cipher, EnvelopeEncryptedData, Key, Zeroizing, aead,
};
use mogh_error::{AddStatusCodeError as _, anyhow::Context as _};

use super::keys::{
  encryption_keys, is_not_initialized, usable_encryption_key,
};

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

/// The master key `encryption_key_id` names, for a decrypt. `None`
/// when it awaits initialization (Memory kind, or a remote key whose
/// provider chain ends at one): its data reads as absent. Any other
/// load failure (unreachable KMS, bad key file) is a real error:
/// silently empty data would look like data loss.
async fn master_for_decrypt(
  encryption_key_id: &str,
) -> mogh_error::Result<Option<std::sync::Arc<Key>>> {
  match encryption_keys().get_or_insert(encryption_key_id).await {
    Ok(master) => Ok(Some(master.key.clone())),
    Err(e) if is_not_initialized(&e) => Ok(None),
    // Keeping the status, the key-usable one: an archived key is a
    // 409, an unreachable KMS a 503.
    Err(e) => Err(
      e.error
        .context("Failed to load encryption key")
        .status_code(e.status),
    ),
  }
}

/// The stored envelope as mogh_encryption's.
fn envelope_of(data: EncryptedData) -> EnvelopeEncryptedData {
  EnvelopeEncryptedData {
    key: mogh_encryption::EncryptedData {
      data: data.key,
      nonce: data.key_nonce,
    },
    data: mogh_encryption::EncryptedData {
      data: data.data,
      nonce: data.data_nonce,
    },
  }
}

/// If Err, the key failed to load or decryption failed.
/// If None, the encryption key awaits initialization.
pub async fn decrypt_data<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
) -> mogh_error::Result<Option<Zeroizing<Vec<u8>>>> {
  let Some(master) = master_for_decrypt(encryption_key_id).await?
  else {
    return Ok(None);
  };
  let data = aead::envelope_decrypt(
    &envelope_of(data),
    &master,
    associated_data,
  )?;
  Ok(Some(data))
}

/// [decrypt_data] for text: the plaintext as a string, wiped on
/// drop like the bytes (checked as UTF-8 in place, no unwiped copy).
pub async fn decrypt_string<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
) -> mogh_error::Result<Option<Zeroizing<String>>> {
  let Some(master) = master_for_decrypt(encryption_key_id).await?
  else {
    return Ok(None);
  };
  let text = aead::envelope_decrypt_string(
    &envelope_of(data),
    &master,
    associated_data,
  )?;
  Ok(Some(text))
}

/// Hand a decrypted string over to an api response: the buffer
/// moves out unwiped, since the response owns it from here (the
/// serialized body is beyond reach anyway). The one place wrapped
/// plaintext is unwrapped; do not use it to skip the wrapping.
pub fn into_plain(mut data: Zeroizing<String>) -> String {
  std::mem::take(&mut *data)
}

/// Moves the envelope onto another master key: its data key is
/// unwrapped with the old master and wrapped again with the new
/// master's cipher (mogh_encryption's
/// [envelope_rewrap](aead::envelope_rewrap)), the data layer kept
/// byte for byte, so it costs the same whatever the size of the
/// data. The data layer is still decrypted (the plaintext dropped,
/// wiped): an envelope whose data no longer opens with its key is an
/// error, never moved onto the new key as if it were readable (a
/// key-wide rotation reports such a row as failed, and it keeps its
/// key).
///
/// Both keys load through [usable_encryption_key]: a key that is
/// not usable answers with its status (409 awaiting initialization,
/// 503 its KMS unreachable, 400 unknown).
pub async fn rotate_encryption_key<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
  new_encryption_key_id: &str,
) -> mogh_error::Result<EncryptedData> {
  let old_master = usable_encryption_key(encryption_key_id).await?;
  let new_master =
    usable_encryption_key(new_encryption_key_id).await?;
  let EnvelopeEncryptedData { key, data } = aead::envelope_rewrap(
    &envelope_of(data),
    &old_master.key,
    &new_master.key,
    associated_data,
    new_master.cipher,
  )?;
  Ok(EncryptedData {
    key: key.data,
    key_nonce: key.nonce,
    data: data.data,
    data_nonce: data.nonce,
  })
}

/// [rotate_encryption_key] for the key half of an envelope alone,
/// its data layer left empty ([DataKeyRow::envelope]): the data key
/// is unwrapped with the old master (32 bytes, or an error) and
/// wrapped again with the new master's cipher, the data passed
/// through untouched. The paged rotations of a key's / container's
/// rows move envelopes so, the data never leaving its row (a file's
/// contents can be large): they can't authenticate the data layer,
/// so a row whose data no longer opens moves like the others, and
/// fails on its next read as it would have before.
///
/// [DataKeyRow::envelope]: crate::db::query::data_key::DataKeyRow::envelope
pub async fn rewrap_data_key<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
  new_encryption_key_id: &str,
) -> mogh_error::Result<EncryptedData> {
  let old_master = usable_encryption_key(encryption_key_id).await?;
  let new_master =
    usable_encryption_key(new_encryption_key_id).await?;
  let data_key = aead::decrypt(
    &mogh_encryption::EncryptedData {
      data: data.key,
      nonce: data.key_nonce,
    },
    &old_master.key,
    associated_data,
  )?;
  let data_key = Key::from_slice(&data_key).context(
    "The envelope's data key is not 32 bytes after decryption",
  )?;
  let mogh_encryption::EncryptedData {
    data: key,
    nonce: key_nonce,
  } = aead::encrypt(
    data_key.as_bytes(),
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

/// Decrypts the data and encrypts it again under a fresh data key,
/// on the same master key, which loads through
/// [usable_encryption_key]: one awaiting initialization is a 409
/// (initialize it), never a failure of its own.
pub async fn rotate_envelope_key<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
) -> mogh_error::Result<EncryptedData> {
  let master = usable_encryption_key(encryption_key_id).await?;
  reencrypt(&master.key, data, associated_data, master.cipher)
}

/// [rotate_envelope_key] with `cipher` rather than the key's own:
/// both layers encrypted again with it, under a fresh data key. A
/// cipher conversion converts by the cipher it was started for, so a
/// change of the key's cipher racing it never mixes its output. The
/// data is decrypted first: an envelope whose data no longer opens
/// fails, never converted as if readable.
pub async fn reencrypt_envelope<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
  cipher: Cipher,
) -> mogh_error::Result<EncryptedData> {
  let master = usable_encryption_key(encryption_key_id).await?;
  reencrypt(&master.key, data, associated_data, cipher)
}

fn reencrypt<A: AssociatedData>(
  master: &Key,
  data: EncryptedData,
  associated_data: &A,
  cipher: Cipher,
) -> mogh_error::Result<EncryptedData> {
  let data = aead::envelope_decrypt(
    &envelope_of(data),
    master,
    associated_data,
  )?;
  let EnvelopeEncryptedData { key, data } =
    aead::envelope_encrypt(&data, master, associated_data, cipher)?;
  Ok(EncryptedData {
    key: key.data,
    key_nonce: key.nonce,
    data: data.data,
    data_nonce: data.nonce,
  })
}

/// The data key of an envelope wrapped again with `cipher`, on the
/// master key it rests under: the conversion of an envelope whose
/// data is on `cipher` already (moved onto the key from one using
/// it), so its data is passed through untouched, as for
/// [rewrap_data_key]. The data key must unwrap (32 bytes) with the
/// master, or it is an error.
pub async fn rewrap_key_half<A: AssociatedData>(
  encryption_key_id: &str,
  data: EncryptedData,
  associated_data: &A,
  cipher: Cipher,
) -> mogh_error::Result<EncryptedData> {
  let master = usable_encryption_key(encryption_key_id).await?;
  let data_key = aead::decrypt(
    &mogh_encryption::EncryptedData {
      data: data.key,
      nonce: data.key_nonce,
    },
    &master.key,
    associated_data,
  )?;
  let data_key = Key::from_slice(&data_key).context(
    "The envelope's data key is not 32 bytes after decryption",
  )?;
  let mogh_encryption::EncryptedData {
    data: key,
    nonce: key_nonce,
  } = aead::encrypt(
    data_key.as_bytes(),
    &master.key,
    associated_data,
    cipher,
  )?;
  Ok(EncryptedData {
    key,
    key_nonce,
    data: data.data,
    data_nonce: data.data_nonce,
  })
}
