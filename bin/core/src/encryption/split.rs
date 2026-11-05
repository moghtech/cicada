//! Split keys: a master key split into shares, one per part (another
//! encryption key, of any kind). The master is the XOR of every
//! share: each share alone is uniformly random, so every share short
//! of all of them says nothing about the master. Each share rests on
//! the database envelope encrypted under its part
//! (`encryption_key_parts`), bound to its own row id behind a domain
//! prefix ([share_associated_data]). The key loads only when every
//! part does: decrypting at rest takes the database and every part.

use std::{future::Future, pin::Pin};

use cicada_client::entities::{
  EncryptedData,
  encryption_key::{EncryptionKeyId, EncryptionKeyRecord},
};
use mogh_encryption::{EnvelopeEncryptedData, Key, Zeroizing, aead};
use mogh_error::{
  AddStatusCodeError as _,
  anyhow::{self, Context as _, anyhow},
};
use uuid::Uuid;

use crate::db::query::encryption_key_part::{
  NewShare, ShareRow, list_shares, share_associated_data,
};

use super::keys::{
  KEY_NOT_INITIALIZED, LoadedKey, encryption_keys, is_not_initialized,
};

/// The fewest parts a Split key takes: one part would hold the
/// whole key.
pub const MIN_PARTS: usize = 2;

/// The most parts a Split key takes, a bound on the loads (and
/// remote round trips) behind one key.
pub const MAX_PARTS: usize = 8;

/// XORs `share` into `acc`.
fn xor_into(acc: &mut [u8; Key::LEN], share: &[u8; Key::LEN]) {
  for (a, b) in acc.iter_mut().zip(share) {
    *a ^= b;
  }
}

/// Splits `master` into `n` shares whose XOR is `master`: `n - 1`
/// random keys, and the last one the master XOR the others. Any
/// `n - 1` of them are independent uniform values.
pub fn split(master: &Key, n: usize) -> Vec<Key> {
  let mut last = Zeroizing::new([0u8; Key::LEN]);
  last.copy_from_slice(master.as_bytes());
  let mut shares = Vec::with_capacity(n);
  for _ in 1..n {
    let share = Key::generate();
    xor_into(&mut last, share.as_bytes());
    shares.push(share);
  }
  // Wipes `last`.
  shares.push(Key::from_bytes(&mut last));
  shares
}

/// The master key the shares XOR to.
pub fn combine<'a>(shares: impl IntoIterator<Item = &'a Key>) -> Key {
  let mut master = Zeroizing::new([0u8; Key::LEN]);
  for share in shares {
    xor_into(&mut master, share.as_bytes());
  }
  // Wipes `master`.
  Key::from_bytes(&mut master)
}

fn envelope_of(data: &EncryptedData) -> EnvelopeEncryptedData {
  EnvelopeEncryptedData {
    key: mogh_encryption::EncryptedData {
      data: data.key.clone(),
      nonce: data.key_nonce.clone(),
    },
    data: mogh_encryption::EncryptedData {
      data: data.data.clone(),
      nonce: data.data_nonce.clone(),
    },
  }
}

/// Opens the share stored at row `id` with its part.
fn open_share(
  id: Uuid,
  envelope: &EncryptedData,
  part: &Key,
) -> anyhow::Result<Key> {
  let plain = aead::envelope_decrypt(
    &envelope_of(envelope),
    part,
    &share_associated_data(id),
  )?;
  Key::from_slice(&plain).context("The share is not 32 bytes")
}

/// The shares of `master`, one per part in order, each sealed under
/// its part (loaded, with its own cipher) with a fresh row id as its
/// associated data. Every sealed share is opened again and the
/// shares combined before they are handed out: a set that does not
/// give back `master` would leave the key unloadable once its copy
/// in memory goes, so it is an error here instead.
pub fn seal(
  master: &Key,
  parts: &[(EncryptionKeyId, LoadedKey)],
) -> mogh_error::Result<Vec<NewShare>> {
  let shares = split(master, parts.len());
  let sealed = parts
    .iter()
    .zip(&shares)
    .map(|((id, part), share)| -> anyhow::Result<NewShare> {
      let row = Uuid::now_v7();
      let EnvelopeEncryptedData { key, data } =
        aead::envelope_encrypt(
          share.as_bytes(),
          &part.key,
          &share_associated_data(row),
          part.cipher,
        )?;
      Ok(NewShare {
        id: row,
        encryption_key: id.clone(),
        envelope: EncryptedData {
          key: key.data,
          key_nonce: key.nonce,
          data: data.data,
          data_nonce: data.nonce,
        },
      })
    })
    .collect::<anyhow::Result<Vec<_>>>()
    .context("Failed to seal the Split key's shares")?;
  let opened = sealed
    .iter()
    .zip(parts)
    .map(|(share, (_, part))| {
      open_share(share.id, &share.envelope, &part.key)
    })
    .collect::<anyhow::Result<Vec<_>>>()
    .context("Failed to open the sealed shares again")?;
  if combine(&opened) != *master {
    return Err(
      anyhow!("The sealed shares do not combine to the key").into(),
    );
  }
  Ok(sealed)
}

/// Loads a Split key's master key: every part loaded (concurrently,
/// through the key map, so each part's own load lock and failure
/// cache apply), each share opened with its part, the shares
/// combined. The caller verifies the result against the key's
/// verification blob.
///
/// A part failing to load fails the key with that part's status. A
/// part failing for real (503: its KMS unreachable, ...) wins over
/// one awaiting initialization, so an outage never reads as absent
/// data; only when every part that fails awaits initialization does
/// the error keep [KEY_NOT_INITIALIZED] in its chain (409, data
/// reading as absent), like an External key behind a Memory
/// bootstrap key.
///
/// Returns an explicitly boxed `Send` future to break the
/// `get_or_insert` -> `load_material` -> `load_split_key` ->
/// `get_or_insert` future cycle (both its size and its auto-trait
/// computation). No write may close a loop
/// (`ensure_acyclic_key_chain`), so the recursion always ends.
pub fn load_split_key<'a>(
  key: &'a EncryptionKeyRecord,
) -> Pin<Box<dyn Future<Output = mogh_error::Result<Key>> + Send + 'a>>
{
  Box::pin(async move {
    let shares = list_shares(&key.id).await?;
    if shares.len() < MIN_PARTS {
      return Err(
        anyhow!(
          "Split key '{}' holds {} share(s): it needs one per part, \
          at least {MIN_PARTS}",
          key.name,
          shares.len()
        )
        .into(),
      );
    }
    let loads = shares.iter().map(|share| {
      encryption_keys().get_or_insert(&share.encryption_key.0)
    });
    let loaded = futures_util::future::join_all(loads).await;

    let mut parts = Vec::with_capacity(shares.len());
    let mut waiting = Vec::new();
    let mut failed = None;
    for (share, part) in shares.iter().zip(loaded) {
      match part {
        Ok(part) => parts.push((share, part)),
        Err(e) if is_not_initialized(&e) => {
          waiting.push(format!("'{}'", share.part_name))
        }
        Err(e) => {
          if failed.is_none() {
            failed = Some((share.part_name.clone(), e));
          }
        }
      }
    }
    if let Some((name, e)) = failed {
      let waiting = if waiting.is_empty() {
        String::new()
      } else {
        format!(
          " (and part(s) {} await initialization)",
          waiting.join(", ")
        )
      };
      let status = e.status;
      return Err(
        e.error
          .context(format!(
            "Split key '{}' cannot load: its part '{name}' fails to \
            load{waiting}",
            key.name
          ))
          .status_code(status),
      );
    }
    if !waiting.is_empty() {
      return Err(
        anyhow!(KEY_NOT_INITIALIZED)
          .context(format!(
            "Split key '{}' awaits the initialization of its part(s) {}",
            key.name,
            waiting.join(", ")
          ))
          .into(),
      );
    }

    let opened = parts
      .iter()
      .map(|(share, part): &(&ShareRow, LoadedKey)| {
        open_share(share.id, &share.envelope, &part.key).with_context(
          || {
            format!(
              "Failed to open the share of Split key '{}' held under \
              its part '{}'",
              key.name, share.part_name
            )
          },
        )
      })
      .collect::<anyhow::Result<Vec<_>>>()?;
    Ok(combine(&opened))
  })
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn shares_combine_to_the_master() {
    for n in MIN_PARTS..=MAX_PARTS {
      let master = Key::generate();
      let shares = split(&master, n);
      assert_eq!(shares.len(), n);
      assert!(combine(&shares) == master, "{n} shares");
    }
  }

  #[test]
  fn fewer_shares_do_not_combine_to_the_master() {
    let master = Key::generate();
    let shares = split(&master, 3);
    for skip in 0..shares.len() {
      let partial = shares
        .iter()
        .enumerate()
        .filter(|(i, _)| *i != skip)
        .map(|(_, share)| share);
      assert!(combine(partial) != master);
    }
    // No share is the master itself.
    for share in &shares {
      assert!(*share != master);
    }
  }

  #[test]
  fn splits_differ_each_time() {
    let master = Key::generate();
    let first = split(&master, 2);
    let second = split(&master, 2);
    assert!(first[0] != second[0]);
    assert!(first[1] != second[1]);
  }

  #[test]
  fn sealed_shares_open_under_their_own_row_only() {
    let master = Key::generate();
    let parts = [
      (
        EncryptionKeyId(String::from("enckey_a")),
        LoadedKey {
          key: std::sync::Arc::new(Key::generate()),
          cipher: mogh_encryption::Cipher::XChaCha20Poly1305,
        },
      ),
      (
        EncryptionKeyId(String::from("enckey_b")),
        LoadedKey {
          key: std::sync::Arc::new(Key::generate()),
          cipher: mogh_encryption::Cipher::Aes256Gcm,
        },
      ),
    ];
    let sealed = seal(&master, &parts).unwrap();
    assert_eq!(sealed.len(), 2);
    let opened = sealed
      .iter()
      .zip(&parts)
      .map(|(share, (_, part))| {
        open_share(share.id, &share.envelope, &part.key).unwrap()
      })
      .collect::<Vec<_>>();
    assert!(combine(&opened) == master);
    // A share moved to another row does not open there.
    assert!(
      open_share(sealed[1].id, &sealed[0].envelope, &parts[0].1.key)
        .is_err()
    );
    // Nor under the other part.
    assert!(
      open_share(sealed[0].id, &sealed[0].envelope, &parts[1].1.key)
        .is_err()
    );
  }

  #[test]
  fn share_associated_data_is_domain_separated() {
    let id = Uuid::now_v7();
    let aad = share_associated_data(id);
    assert!(aad.starts_with("cicada-split\0"));
    assert!(!aad.starts_with("cicada-kms\0"));
    assert_ne!(aad, id.to_string());
  }
}
