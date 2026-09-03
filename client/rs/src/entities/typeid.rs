//! Resource ids in the [TypeID](https://github.com/jetify-com/typeid)
//! format: a type prefix, an underscore, and the 128 bit id encoded
//! as 26 lowercase Crockford base32 characters. The 128 bits are a
//! UUIDv7, so ids of one type sort by creation time.
//!
//! The prefix makes ids self describing in logs, URLs and payloads,
//! and lets the server reject an id of the wrong type up front. The
//! encoding matches ULID's, so the suffix is also a valid ULID.

use std::fmt;

const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

/// Implemented by the resource id newtypes via [crate::resource_id!].
pub trait ResourceId: Sized {
  /// The type prefix, eg. `fs` for filesystems.
  const PREFIX: &'static str;

  fn from_id_string(id: String) -> Self;
  fn id_str(&self) -> &str;

  /// Builds the id for a 128 bit value (eg. a UUID).
  fn from_u128(id: u128) -> Self {
    Self::from_id_string(encode(Self::PREFIX, id))
  }

  /// The 128 bit value, validating the format and that the
  /// prefix is the one for this type.
  fn to_u128(&self) -> Result<u128, InvalidId> {
    decode(Self::PREFIX, self.id_str())
  }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidId {
  pub expected_prefix: &'static str,
  pub id: String,
}

impl fmt::Display for InvalidId {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(
      f,
      "Invalid id {:?}, expected the form {}_<26 base32 characters>",
      self.id, self.expected_prefix
    )
  }
}

impl std::error::Error for InvalidId {}

pub fn encode(prefix: &str, id: u128) -> String {
  let mut out = String::with_capacity(prefix.len() + 1 + 26);
  out.push_str(prefix);
  out.push('_');
  // 26 chars * 5 bits = 130 bits: the first char (shift 125) only
  // has the top 3 bits, so it is always 0-7, the rest hold 5 each.
  for i in (0..26).rev() {
    let bits = ((id >> (i * 5)) & 0x1f) as usize;
    out.push(ALPHABET[bits] as char);
  }
  out
}

pub fn decode(
  prefix: &'static str,
  id: &str,
) -> Result<u128, InvalidId> {
  let invalid = || InvalidId {
    expected_prefix: prefix,
    id: id.to_string(),
  };
  let suffix = id
    .strip_prefix(prefix)
    .and_then(|rest| rest.strip_prefix('_'))
    .ok_or_else(invalid)?;
  decode_suffix(suffix).ok_or_else(invalid)
}

/// Decodes a well formed id of any resource type, returning the
/// 128 bit value, for callers matching ids across several types
/// (eg. the audit log actor / target filters).
pub fn decode_any(id: &str) -> Option<u128> {
  let (_, suffix) = id.rsplit_once('_')?;
  decode_suffix(suffix)
}

fn decode_suffix(suffix: &str) -> Option<u128> {
  if suffix.len() != 26 {
    return None;
  }
  let mut value: u128 = 0;
  for (i, c) in suffix.bytes().enumerate() {
    let digit =
      ALPHABET.iter().position(|&a| a == c.to_ascii_lowercase())?;
    // The first character encodes only 3 bits: anything above
    // '7' would overflow 128 bits.
    if i == 0 && digit > 7 {
      return None;
    }
    value = (value << 5) | digit as u128;
  }
  Some(value)
}

#[cfg(test)]
mod tests {
  use super::*;

  /// `decode_any` accepts a well formed id of any prefix (agreeing
  /// with the typed decode), case insensitively, and rejects a
  /// missing prefix separator, a wrong length suffix, an out of
  /// alphabet character and a leading digit that would overflow.
  #[test]
  fn decode_any_matches_typed_decode_and_rejects_malformed() {
    let id = 0x0190_1234_5678_7abc_9def_0123_4567_89abu128;
    for prefix in ["fs", "user", "node", "secret_mapping"] {
      let s = encode(prefix, id);
      assert_eq!(decode_any(&s), Some(id), "{s}");
      assert_eq!(decode_any(&s), decode(prefix, &s).ok(), "{s}");
      assert_eq!(decode_any(&s.to_uppercase()), Some(id), "{s}");
    }
    assert_eq!(decode_any(&encode("x", 0)), Some(0));
    assert_eq!(decode_any(&encode("x", u128::MAX)), Some(u128::MAX));
    // A bare suffix has no prefix separator.
    let suffix = encode("fs", id).split_off(3);
    assert_eq!(suffix.len(), 26);
    assert_eq!(decode_any(&suffix), None);
    assert_eq!(decode_any(""), None);
    assert_eq!(decode_any("fs_"), None);
    assert_eq!(decode_any(&format!("fs_{}", &suffix[1..])), None);
    assert_eq!(decode_any(&format!("fs_{suffix}0")), None);
    assert_eq!(decode_any(&format!("fs_{}!", &suffix[..25])), None);
    // Only a leading 0-7 fits 128 bits.
    assert_eq!(decode_any(&format!("fs_8{}", &suffix[1..])), None);
    assert_eq!(
      decode_any("fs_7zzzzzzzzzzzzzzzzzzzzzzzzz"),
      Some(u128::MAX)
    );
  }

  #[test]
  fn round_trips_and_validates() {
    let id = 0x0190_1234_5678_7abc_9def_0123_4567_89abu128;
    let s = encode("fs", id);
    assert_eq!(s.len(), 3 + 26);
    assert!(s.starts_with("fs_"));
    assert_eq!(decode("fs", &s).unwrap(), id);
    // Case insensitive decode.
    assert_eq!(
      decode("fs", &s.to_uppercase().replace("FS_", "fs_")).unwrap(),
      id
    );
    assert_eq!(decode("fs", &encode("fs", 0)).unwrap(), 0);
    assert_eq!(
      decode("fs", &encode("fs", u128::MAX)).unwrap(),
      u128::MAX
    );
    assert_eq!(
      encode("fs", u128::MAX),
      "fs_7zzzzzzzzzzzzzzzzzzzzzzzzz"
    );

    // Wrong prefix, wrong length, bad characters, overflow.
    assert!(decode("node", &s).is_err());
    assert!(decode("fs", "fs_abc").is_err());
    assert!(decode("fs", "fs_0000000000000000000000000u").is_err());
    assert!(decode("fs", "fs_8zzzzzzzzzzzzzzzzzzzzzzzzz").is_err());
    assert!(decode("fs", "01M0GRVWGBN2N1EWGH7SCSDREC").is_err());
  }
}
