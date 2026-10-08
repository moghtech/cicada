//! The wire format of the WrapKey / UnwrapKey api (Cicada acting
//! as another Core's KMS): the wrapped blob is an envelope
//! ([EncryptedData], the master-key-wrapped DEK plus the
//! ciphertext) serialized behind a versioned prefix, opaque to the
//! caller. Shared by the api resolvers (this Core as the KMS) and
//! [super::RemoteCicada] (this Core as the consumer).

use cicada_client::entities::EncryptedData;
use data_encoding::BASE64;
use mogh_error::anyhow::{self, Context as _, anyhow};

/// The most bytes one wrap call takes (decoded): this is a
/// key-wrapping api, not bulk encryption. Master keys are 32
/// bytes; the headroom covers encodings around them.
pub const MAX_WRAP_BYTES: usize = 512;

/// The most bytes of associated data (`context`) a wrap binds.
pub const MAX_CONTEXT_BYTES: usize = 256;

/// The most bytes a well-formed blob can be, with headroom: caps
/// what UnwrapKey parses and what a consumer stores.
pub const MAX_BLOB_BYTES: usize = 8 << 10;

/// The blob version prefix.
const BLOB_PREFIX: &str = "ck1:";

/// The associated data actually bound into a wrap: the caller's
/// `context` behind a domain prefix. A blob is the same envelope
/// shape as this Core's own row envelopes (secrets, nodes,
/// credentials), whose associated data are bare ids — without the
/// prefix, UnwrapKey would decrypt any row envelope stored under a
/// flagged key for whoever can read the database (and WrapKey
/// forge one). The prefix makes the two domains cryptographically
/// disjoint.
pub fn wrap_aad(context: &str) -> String {
  format!("cicada-kms\0{context}")
}

/// The blob of a wrapped envelope.
pub fn encode_blob(data: &EncryptedData) -> anyhow::Result<String> {
  let json = serde_json::to_vec(data)
    .context("Failed to serialize the wrapped envelope")?;
  Ok(format!("{BLOB_PREFIX}{}", BASE64.encode(&json)))
}

/// The wrapped envelope of a blob. The error never echoes the
/// blob.
pub fn decode_blob(blob: &str) -> anyhow::Result<EncryptedData> {
  let blob = blob.trim();
  if blob.len() > MAX_BLOB_BYTES {
    return Err(anyhow!("The blob exceeds {MAX_BLOB_BYTES} bytes"));
  }
  let body = blob.strip_prefix(BLOB_PREFIX).with_context(|| {
    format!("Not a WrapKey blob (expected a '{BLOB_PREFIX}' prefix)")
  })?;
  let json = BASE64
    .decode(body.as_bytes())
    .context("Not a WrapKey blob (invalid base64)")?;
  serde_json::from_slice(&json)
    .map_err(crate::clients::json_error)
    .context("Not a WrapKey blob (invalid envelope)")
}

#[cfg(test)]
mod tests {
  use super::*;

  fn envelope() -> EncryptedData {
    EncryptedData {
      key: String::from("a2V5"),
      key_nonce: String::from("bm9uY2Ux"),
      data: String::from("ZGF0YQ=="),
      data_nonce: String::from("bm9uY2Uy"),
    }
  }

  #[test]
  fn wrap_aad_is_domain_separated() {
    // Never equal to a bare id / context (the row envelopes' AAD),
    // and the NUL keeps a crafted context from colliding with
    // another context's prefix.
    assert_eq!(wrap_aad(""), "cicada-kms\0");
    assert_eq!(wrap_aad("secret_x"), "cicada-kms\0secret_x");
    assert_ne!(wrap_aad("a"), wrap_aad("b"));
  }

  #[test]
  fn blobs_round_trip() {
    let blob = encode_blob(&envelope()).unwrap();
    assert!(blob.starts_with("ck1:"), "{blob}");
    let decoded = decode_blob(&blob).unwrap();
    assert_eq!(decoded.key, "a2V5");
    assert_eq!(decoded.data_nonce, "bm9uY2Uy");
    // Tolerates surrounding whitespace, as stored values may carry.
    assert!(decode_blob(&format!(" {blob}\n")).is_ok());
  }

  #[test]
  fn garbage_blobs_are_refused_without_echo() {
    for bad in [
      "",
      "not a blob",
      "ck1:!!!!",
      "ck1:aGk=", // valid base64, not an envelope
      &format!("ck2:{}", "a".repeat(40)),
      &format!("ck1:{}", "a".repeat(MAX_BLOB_BYTES + 8)),
      // Valid base64 of JSON of another type: serde's own message
      // would quote it.
      &format!("ck1:{}", BASE64.encode(br#""echoed-ciphertext""#)),
      &format!(
        "ck1:{}",
        BASE64.encode(br#"{"key": "echoed-ciphertext"}"#)
      ),
    ] {
      let error = format!("{:#}", decode_blob(bad).unwrap_err());
      assert!(error.contains("blob"), "{error}");
      if bad.len() > 16 {
        assert!(!error.contains(&bad[8..16]), "echoed: {error}");
      }
      assert!(!error.contains("echoed-ciphertext"), "{error}");
    }
  }
}
