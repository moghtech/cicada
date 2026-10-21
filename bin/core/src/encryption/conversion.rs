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

use cicada_client::entities::encryption_key::{
  EncryptionKeyCipher, EncryptionKeyId,
};
use mogh_encryption::Cipher;

use crate::db::query::{
  self,
  conversion::{EnvelopeHolder, UnconvertedRow},
};

use super::{
  envelope::{reencrypt_envelope, rewrap_key_half},
  keys::{cipher_of, usable_encryption_key},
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
/// new cipher: every envelope with a layer on another cipher (the
/// data re-encrypted under a fresh data key, or just the data key
/// rewrapped when the data is on `cipher` already). The key must be
/// loaded (409 while it awaits initialization).
///
/// A row that fails keeps its previous cipher and does not stop the
/// run; the error reports the remainder, converted by sending the
/// key's cipher again once the cause is fixed. Either way the run
/// ends by counting what is left under the key, and leaves the key's
/// `cipher_pending` set while anything is. Returns the number of
/// envelopes converted.
pub async fn convert_key_contents(
  key: &EncryptionKeyId,
  cipher: EncryptionKeyCipher,
) -> mogh_error::Result<u64> {
  // Every row is decrypted and encrypted again under the key.
  usable_encryption_key(&key.0).await?;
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
