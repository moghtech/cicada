//! The ciphertext of the content tables (`nodes`, `secrets` and
//! `checkpoints`), as their `data_data` column stores it: the raw
//! bytes (BYTEA), where every other layer of Cicada (the envelope
//! types, mogh_encryption, the api) keeps the lib's text form, a
//! cipher marker and the bytes in base64url (`$aes256gcm$<base64>`).
//! The ciphertext is random bytes: as text it costs a third more
//! storage, WAL and network on the three largest tables, and
//! compression gains nothing on either form.
//!
//! [payload_bytes] and [payload_text] are the one conversion between
//! the two forms, at the database boundary: each writer of the column
//! (the row inserts and updates, the batch binds of the reconcilers
//! and the checkpoint writer, the cipher conversion) stores
//! [payload_bytes], each reader maps it back with [payload_text].
//! The other envelope columns (the wrapped data key, the two nonces)
//! stay text, and so do the envelopes of the other tables (small).
//!
//! The marker is not stored: the row's data nonce tells the cipher
//! by its length ([cipher_of_nonce]), as the schema's `nonce_cipher`
//! tells it. Each cipher of mogh_encryption has a nonce length of its
//! own (24 bytes XChaCha20-Poly1305, 12 bytes AES-256-GCM), and a
//! payload whose marker disagrees with its nonce does not decrypt, so
//! the pair is refused on the write rather than stored. A round trip
//! (text form, row, text form) is the identity for every text form
//! the lib writes. Text written before the lib had markers carries
//! none and is XChaCha20-Poly1305: it reads back with the marker,
//! which the lib reads the same.

use data_encoding::BASE64URL;
use mogh_encryption::Cipher;
use mogh_error::anyhow::{Context as _, anyhow};

/// The length of a `cipher` nonce in its text form (base64url).
/// mogh_encryption keeps the nonce sizes to itself: this match is
/// exhaustive, so a cipher added to the lib does not compile here
/// until the rule of [cipher_of_nonce] covers it (and the tests
/// check it tells the new cipher apart from the others by length).
const fn nonce_text_len(cipher: Cipher) -> usize {
  match cipher {
    // 24 bytes
    Cipher::XChaCha20Poly1305 => 32,
    // 12 bytes
    Cipher::Aes256Gcm => 16,
  }
}

/// Each cipher of mogh_encryption, for [cipher_of_nonce].
const CIPHERS: [Cipher; 2] =
  [Cipher::XChaCha20Poly1305, Cipher::Aes256Gcm];

/// The cipher of a payload by the text length of its nonce, as the
/// schema's `nonce_cipher` tells it. None for a length no cipher
/// uses (a corrupt row).
fn cipher_of_nonce(nonce: &str) -> Option<Cipher> {
  CIPHERS
    .into_iter()
    .find(|cipher| nonce_text_len(*cipher) == nonce.len())
}

/// The marker the lib puts before the base64url payload of
/// `cipher`'s text form: `$<cipher>$` (the lib's `Display` of the
/// cipher is the marker's name).
fn marker(cipher: Cipher) -> String {
  format!("${cipher}$")
}

/// The text form's payload (`data`, its nonce `nonce`) as the row
/// stores it: the ciphertext bytes, the marker left off. The marker
/// (none for text from before the lib had markers, which is
/// XChaCha20-Poly1305) must name the cipher the nonce's length
/// tells, else the envelope is refused: it cannot decrypt, and the
/// stored bytes would read back under the other marker.
///
/// Borrowed, so a caller drops the text as soon as it is done with
/// it: the bytes take three quarters of its size.
pub fn payload_bytes(
  data: &str,
  nonce: &str,
) -> mogh_error::Result<Vec<u8>> {
  let cipher = cipher_of_nonce(nonce)
    .context("The ciphertext's nonce has a length no cipher uses")?;
  let payload = match data.strip_prefix('$') {
    Some(_) => {
      data.strip_prefix(&marker(cipher)).ok_or_else(|| {
        anyhow!(
          "The ciphertext's format marker does not name the cipher \
        its nonce belongs to ({cipher})"
        )
      })?
    }
    // The text form from before the markers: XChaCha20-Poly1305.
    None if cipher == Cipher::XChaCha20Poly1305 => data,
    None => {
      return Err(
        anyhow!(
          "The ciphertext has no format marker, but its nonce \
          belongs to {cipher}"
        )
        .into(),
      );
    }
  };
  Ok(
    BASE64URL
      .decode(payload.as_bytes())
      .context("The ciphertext is not valid base64url")?,
  )
}

/// The ciphertext bytes of a row (`bytes`, its nonce `nonce`) in the
/// lib's text form: the marker of the cipher the nonce's length
/// tells, then the bytes in base64url. Encoded straight from the
/// borrowed bytes (a row's buffer) into a string of the exact size.
pub fn payload_text(
  bytes: &[u8],
  nonce: &str,
) -> mogh_error::Result<String> {
  let cipher = cipher_of_nonce(nonce).context(
    "The stored ciphertext's nonce has a length no cipher uses",
  )?;
  let marker = marker(cipher);
  let mut text = String::with_capacity(
    marker.len() + BASE64URL.encode_len(bytes.len()),
  );
  text.push_str(&marker);
  BASE64URL.encode_append(bytes, &mut text);
  Ok(text)
}

#[cfg(test)]
mod tests {
  use mogh_encryption::{Key, aead};

  use super::*;

  /// Each cipher of mogh_encryption. The match is exhaustive: a
  /// cipher added to the lib fails to compile here until it is
  /// listed, and then [the_nonce_tells_each_cipher_apart] fails
  /// while the rule does not tell it from the others.
  fn every_lib_cipher() -> Vec<Cipher> {
    let every = CIPHERS.to_vec();
    for cipher in &every {
      match cipher {
        Cipher::XChaCha20Poly1305 | Cipher::Aes256Gcm => {}
      }
    }
    every
  }

  /// The rule covers every cipher of the lib: the text length of a
  /// nonce the lib makes is the one of [nonce_text_len], it leads
  /// back to that cipher alone, and no two ciphers share a length.
  #[test]
  fn the_nonce_tells_each_cipher_apart() {
    let key = Key::generate();
    let ciphers = every_lib_cipher();
    for cipher in &ciphers {
      let sealed = aead::encrypt(b"x", &key, &(), *cipher).unwrap();
      assert_eq!(sealed.nonce.len(), nonce_text_len(*cipher));
      assert_eq!(cipher_of_nonce(&sealed.nonce), Some(*cipher));
      assert!(sealed.data.starts_with(&marker(*cipher)));
      for other in &ciphers {
        if other != cipher {
          assert_ne!(
            nonce_text_len(*other),
            nonce_text_len(*cipher),
            "{other} and {cipher} have nonces of one length: the \
            row needs the marker"
          );
        }
      }
    }
  }

  /// Text form -> row -> text form is the identity for each cipher,
  /// every payload length mod 3 (the padding of base64url) included,
  /// and the bytes are the ciphertext without the marker.
  #[test]
  fn payloads_round_trip_for_every_cipher() {
    let key = Key::generate();
    for cipher in every_lib_cipher() {
      for len in 0..=64usize {
        let plaintext = (0..len).map(|i| i as u8).collect::<Vec<_>>();
        let envelope =
          aead::envelope_encrypt(&plaintext, &key, &"aad", cipher)
            .unwrap();
        let data = &envelope.data;
        let bytes = payload_bytes(&data.data, &data.nonce).unwrap();
        let unmarked =
          data.data.strip_prefix(&marker(cipher)).unwrap();
        assert_eq!(
          bytes,
          BASE64URL.decode(unmarked.as_bytes()).unwrap()
        );
        // The ciphertext: the plaintext and the 16 byte tag.
        assert_eq!(bytes.len(), len + 16);
        assert_eq!(
          payload_text(&bytes, &data.nonce).unwrap(),
          data.data,
          "{cipher}, {len} bytes"
        );
        let opened =
          aead::envelope_decrypt(&envelope, &key, &"aad").unwrap();
        assert_eq!(opened.as_slice(), plaintext.as_slice());
      }
    }
  }

  /// Text without a marker (the lib's form before markers) is
  /// XChaCha20-Poly1305: it is stored, reads back with the marker,
  /// and decrypts the same.
  #[test]
  fn unmarked_text_reads_back_marked() {
    let key = Key::generate();
    let sealed =
      aead::encrypt(b"legacy", &key, &(), Cipher::XChaCha20Poly1305)
        .unwrap();
    let unmarked = sealed
      .data
      .strip_prefix(&marker(Cipher::XChaCha20Poly1305))
      .unwrap()
      .to_string();
    let bytes = payload_bytes(&unmarked, &sealed.nonce).unwrap();
    let text = payload_text(&bytes, &sealed.nonce).unwrap();
    assert_eq!(text, sealed.data);
    let legacy = mogh_encryption::EncryptedData {
      data: unmarked,
      nonce: sealed.nonce.clone(),
    };
    assert_eq!(
      aead::decrypt(&legacy, &key, &()).unwrap().as_slice(),
      aead::decrypt(&sealed, &key, &()).unwrap().as_slice()
    );
  }

  /// A payload that could not decrypt is refused rather than stored
  /// under a marker it did not have: a marker of the other cipher,
  /// an unknown one, no marker on an AES-256-GCM nonce, a nonce of
  /// no cipher, and text that is not base64url. A stored nonce of no
  /// cipher is refused on the read too.
  #[test]
  fn inconsistent_payloads_are_refused() {
    let key = Key::generate();
    let xchacha =
      aead::encrypt(b"x", &key, &(), Cipher::XChaCha20Poly1305)
        .unwrap();
    let aes =
      aead::encrypt(b"x", &key, &(), Cipher::Aes256Gcm).unwrap();
    // The data of one cipher with the nonce of the other.
    assert!(payload_bytes(&xchacha.data, &aes.nonce).is_err());
    assert!(payload_bytes(&aes.data, &xchacha.nonce).is_err());
    let unmarked =
      aes.data.strip_prefix(&marker(Cipher::Aes256Gcm)).unwrap();
    assert!(payload_bytes(unmarked, &aes.nonce).is_err());
    assert!(payload_bytes("$nope$AAAA", &xchacha.nonce).is_err());
    assert!(payload_bytes(&xchacha.data, "AAAA").is_err());
    assert!(
      payload_bytes("$xchacha20poly1305$not base64", &xchacha.nonce)
        .is_err()
    );
    // Messages carry no part of the payload.
    let error = payload_bytes(&aes.data, &xchacha.nonce)
      .unwrap_err()
      .error
      .to_string();
    assert!(!error.contains(&aes.data[12..]));
    assert!(payload_text(b"bytes", "AAAA").is_err());
  }

  /// Every byte value survives, and a large payload converts in
  /// both directions to the lib's own text.
  #[test]
  fn every_byte_value_and_large_payloads_convert() {
    let nonce = BASE64URL.encode(&[7u8; 24]);
    let every = (0..=255u8).collect::<Vec<_>>();
    let text = payload_text(&every, &nonce).unwrap();
    assert_eq!(payload_bytes(&text, &nonce).unwrap(), every);
    let large =
      (0..(4 << 20)).map(|i| (i % 251) as u8).collect::<Vec<_>>();
    let text = payload_text(&large, &nonce).unwrap();
    assert_eq!(
      text.len(),
      "$xchacha20poly1305$".len() + BASE64URL.encode_len(large.len())
    );
    assert_eq!(text.capacity(), text.len());
    assert_eq!(payload_bytes(&text, &nonce).unwrap(), large);
  }
}
