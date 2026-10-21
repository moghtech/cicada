//! Cipher conversions: once a key's cipher changes
//! (UpdateEncryptionKey with `cipher`), everything under the key is
//! encrypted again with the new cipher, both layers of every
//! envelope: the files, secrets and checkpoints, the provider
//! credentials it bootstraps and the app secrets resting under it.
//! The contents are unchanged, so a converted row keeps its
//! `updated_at` (see [query::conversion::write_reencrypted_if]):
//! devices do not refetch it, and the environments' fingerprints
//! hold still.
//!
//! A conversion reads and writes back every byte of ciphertext under
//! the key, where a key rotation only rewraps the data keys. It walks
//! its rows a page at a time like the rotations, re-reading each
//! row's envelope (one file's contents at a time in memory), and
//! writes each back on its own, compare-and-swap on the envelope it
//! read. A row written meanwhile keeps that write: the writer
//! encrypted it with the key's new cipher already. A row that fails
//! keeps its old cipher, which it still decrypts with (each
//! ciphertext records its cipher), and does not stop the run. The key
//! counts what is left (`unconverted_items`) until a run converts it.
//!
//! The key's own verification blob, what every load checks the key
//! material against, is encrypted again first
//! ([convert_verification]), with both blobs checked against the
//! loaded key: a check failing stops the run before any data.

use cicada_client::entities::encryption_key::{
  EncryptionKeyCipher, EncryptionKeyId,
};
use mogh_encryption::{Cipher, Key};
use mogh_error::anyhow::{Context as _, anyhow};

use crate::db::query::{
  self,
  conversion::{EnvelopeHolder, StoredVerification, UnconvertedRow},
};

use super::{
  envelope::{reencrypt_envelope, rewrap_key_half},
  keys::{
    cipher_of, new_verification, usable_encryption_key,
    verify_master_key,
  },
  rotation::page_size,
};

/// The outcome of converting one row.
enum Converted {
  /// The converted envelope landed.
  Yes,
  /// Nothing left to convert: the row is gone, moved onto another
  /// key, or on the cipher already.
  Nothing,
  /// The row was written after its envelope was read: the write-back
  /// was skipped, and the row keeps that write's envelope.
  Skipped,
}

/// Encrypts everything under `key` again with `cipher`, the key's
/// new cipher: its verification blob first ([convert_verification]),
/// then every envelope with a layer on another cipher (the data
/// re-encrypted under a fresh data key, or just the data key
/// rewrapped when the data is on `cipher` already). The key must be
/// loaded (409 while it awaits initialization).
///
/// A row that fails keeps its previous cipher and does not stop the
/// run; the error reports the remainder, converted by sending the
/// key's cipher again once the cause is fixed. Either way the run
/// ends by counting what is left under the key, and leaves the key's
/// `cipher_pending` set while anything is. A verification check
/// failing stops the run before any row, the key left pending.
/// Returns the number of envelopes converted.
pub async fn convert_key_contents(
  key: &EncryptionKeyId,
  cipher: EncryptionKeyCipher,
) -> mogh_error::Result<u64> {
  // Every row is decrypted and encrypted again under the key.
  let master = usable_encryption_key(&key.0).await?;
  convert_verification(key, cipher, &master.key).await?;
  let target = cipher_of(cipher);
  let mut converted = 0u64;
  let mut listed = 0u64;
  let mut first_error: Option<mogh_error::Error> = None;
  for holder in EnvelopeHolder::ALL {
    let mut after = None;
    loop {
      let page = page_size();
      let rows = query::conversion::list_unconverted(
        holder, key, cipher, after, page,
      )
      .await?;
      let done = (rows.len() as i64) < page;
      let Some(last) = rows.last() else {
        break;
      };
      after = Some(last.id);
      listed += rows.len() as u64;
      for row in rows {
        match convert_row(&row, key, cipher, target).await {
          Ok(Converted::Yes) => converted += 1,
          Ok(Converted::Nothing) => {}
          Ok(Converted::Skipped) => info!(
            "Skipped converting {} '{}' to {cipher}: it was written \
            during the conversion, with the key's new cipher",
            holder.noun(),
            row.name
          ),
          Err(e) => {
            warn!(
              "Failed to convert {} '{}' under key '{}' to {cipher} | {:#}",
              holder.noun(),
              row.name,
              key.0,
              e.error
            );
            if first_error.is_none() {
              first_error = Some(
                e.error
                  .context(format!(
                    "Failed to convert {} '{}'",
                    holder.noun(),
                    row.name
                  ))
                  .into(),
              );
            }
          }
        }
      }
      if done {
        break;
      }
    }
  }
  // Counted anew rather than tallied: rows moved onto the key during
  // the run, or written meanwhile, count as they are now.
  let left =
    query::conversion::count_unconverted_under(key, cipher).await?;
  query::conversion::finish_conversion(key, cipher, left).await?;
  if let Some(e) = first_error {
    return Err(
      e.error
        .context(format!(
          "Re-encrypted {converted} of {listed} items with {cipher}; \
          the rest keep their previous cipher. Fix the cause and save \
          the key's cipher again to re-encrypt the remainder"
        ))
        .into(),
    );
  }
  Ok(converted)
}

/// Encrypts the key's verification blob again with `cipher`, unless
/// it is on `cipher` already. Every load checks the key material
/// against this blob, so a blob that does not verify the key would
/// leave the key unloadable after the next restart, and its data
/// unreadable. Two checks guard the replacement, against `master`,
/// the loaded key:
///
/// - the stored blob must verify it, or the record would be
///   re-anchored to other material than its own;
/// - the new blob must verify it before it replaces the stored one.
///
/// The replacement is a compare-and-swap on the stored blob, and the
/// key still using `cipher` (a later change of the cipher converts it
/// itself). Read back afterwards, it must be on `cipher`. A check
/// failing is an error: nothing is re-encrypted.
async fn convert_verification(
  key: &EncryptionKeyId,
  cipher: EncryptionKeyCipher,
  master: &Key,
) -> mogh_error::Result<()> {
  let Some(stored) =
    query::conversion::verification_to_convert(key, cipher).await?
  else {
    return Ok(());
  };
  verify_master_key(
    &stored.verification,
    stored.encrypted.clone(),
    stored.nonce.clone(),
    master,
  )
  .context(
    "The loaded key does not verify against its stored verification \
    blob, which keeps it: nothing was re-encrypted",
  )?;
  let (verification, encrypted) = new_verification(master, cipher)?;
  let new = StoredVerification {
    verification,
    encrypted: encrypted.data,
    nonce: encrypted.nonce,
  };
  verify_master_key(
    &new.verification,
    new.encrypted.clone(),
    new.nonce.clone(),
    master,
  )
  .with_context(|| {
    format!(
      "The new verification blob, encrypted with {cipher}, does not \
      verify the key: the stored one is kept, nothing was re-encrypted"
    )
  })?;
  if !query::conversion::replace_verification_if(
    key,
    cipher,
    &new,
    &stored.encrypted,
  )
  .await?
  {
    info!(
      "Skipped replacing the verification blob of key '{}': it was \
      replaced during the conversion",
      key.0
    );
    return Ok(());
  }
  if query::conversion::verification_to_convert(key, cipher)
    .await?
    .is_some()
  {
    return Err(
      anyhow!(
        "The key's new verification blob is not stored with {cipher}"
      )
      .into(),
    );
  }
  Ok(())
}

/// Converts one listed row: its envelope is read again (the listing
/// carries none), and written back converted unless the row moved
/// off the key or got converted since.
async fn convert_row(
  row: &UnconvertedRow,
  key: &EncryptionKeyId,
  cipher: EncryptionKeyCipher,
  target: Cipher,
) -> mogh_error::Result<Converted> {
  let Some(held) =
    query::conversion::get_envelope(row.holder, row.id, cipher)
      .await?
  else {
    return Ok(Converted::Nothing);
  };
  if held
    .encryption_key
    .as_ref()
    .is_none_or(|held| held.0 != key.0)
  {
    return Ok(Converted::Nothing);
  }
  let expected_data_key = held.envelope.key.clone();
  let landed = if held.data_off {
    let data = reencrypt_envelope(
      &key.0,
      held.envelope,
      &row.associated_data,
      target,
    )
    .await?;
    query::conversion::write_reencrypted_if(
      row.holder,
      row.id,
      key,
      &data,
      &expected_data_key,
    )
    .await?
  } else if held.key_off {
    let data = rewrap_key_half(
      &key.0,
      held.envelope,
      &row.associated_data,
      target,
    )
    .await?;
    query::conversion::write_rewrapped_if(
      row.holder,
      row.id,
      key,
      &data,
      &expected_data_key,
    )
    .await?
  } else {
    return Ok(Converted::Nothing);
  };
  Ok(if landed {
    Converted::Yes
  } else {
    Converted::Skipped
  })
}
