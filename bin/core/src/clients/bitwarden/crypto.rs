//! Bitwarden's client side vault cryptography, legacy ("v1")
//! account scheme — every Vaultwarden account, and the bulk of
//! Bitwarden cloud accounts today. Pure functions over bytes, no
//! I/O, unit tested against vectors produced independently with
//! OpenSSL.
//!
//! - Master key (32 B): PBKDF2-HMAC-SHA256 or Argon2id of the
//!   master password, salted with the account email (trimmed,
//!   lowercased; Argon2id salts with its SHA-256).
//! - Stretched master key (64 B): HKDF-Expand-SHA256 of the master
//!   key with infos `enc` and `mac`.
//! - `EncString` type 2 (`AesCbc256_HmacSha256_B64`, wire
//!   `2.<iv>|<data>|<mac>`, standard padded base64): AES-256-CBC /
//!   PKCS7 under the first 32 B of a 64 B symmetric key,
//!   HMAC-SHA256 over iv ‖ data under the last 32 B. The user key
//!   is wrapped this way under the stretched master key, everything
//!   else under the user, organization or per-item key.
//! - `UnsignedSharedKey` types 3 / 4
//!   (`Rsa2048_Oaep{Sha256,Sha1}_B64`, wire `<type>.<data>`):
//!   organization keys wrapped for the user with RSA-OAEP under
//!   their RSA-2048 public key; the private key travels as PKCS#8
//!   DER wrapped by the user key.
//!
//! Type 0 (AES-CBC without a MAC) is deprecated upstream and
//! refused. Type 7 (the v2 COSE / XChaCha20-Poly1305 scheme) is not
//! implemented yet: refused with a message saying so, so a vault
//! migrated to v2 fails loudly instead of resolving nothing.

use std::fmt;
use std::str::FromStr;

use aes::Aes256;
use cbc::cipher::{
  BlockDecryptMut as _, BlockEncryptMut as _, KeyIvInit as _,
  block_padding::Pkcs7,
};
use data_encoding::BASE64;
use hmac::{Hmac, KeyInit as _, Mac as _};
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::{Context as _, anyhow, bail};
use rsa::pkcs1::DecodeRsaPrivateKey as _;
use rsa::pkcs8::DecodePrivateKey as _;
use sha2::{Digest as _, Sha256};

type HmacSha256 = Hmac<Sha256>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

/// A 32 byte master key (the KDF output).
pub type MasterKey = Zeroizing<[u8; 32]>;
/// A 64 byte symmetric key: 32 bytes AES-256 key, then 32 bytes
/// HMAC-SHA256 key.
pub type SymmetricKey = Zeroizing<[u8; 64]>;

/// Bitwarden's own caps on the KDF settings an account may carry.
/// A server answering with settings beyond them is refused: the
/// derivation cost (memory in particular) is otherwise the
/// server's to pick.
const PBKDF2_MAX_ITERATIONS: u32 = 2_000_000;
const ARGON2_MAX_ITERATIONS: u32 = 10;
const ARGON2_MAX_MEMORY_MIB: u32 = 1024;
const ARGON2_MAX_PARALLELISM: u32 = 16;

/// The account's key derivation function, as the server reports
/// it (`Kdf` 0 = PBKDF2, 1 = Argon2id).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kdf {
  Pbkdf2 {
    iterations: u32,
  },
  Argon2id {
    iterations: u32,
    memory_mib: u32,
    parallelism: u32,
  },
}

impl Kdf {
  pub fn from_wire(
    kdf_type: i32,
    iterations: Option<u32>,
    memory_mib: Option<u32>,
    parallelism: Option<u32>,
  ) -> mogh_error::anyhow::Result<Kdf> {
    match kdf_type {
      0 => {
        let iterations = iterations.context(
          "Bitwarden PBKDF2 settings carry no iteration count",
        )?;
        if iterations == 0 || iterations > PBKDF2_MAX_ITERATIONS {
          bail!(
            "Bitwarden PBKDF2 iteration count {iterations} is out of range (1..={PBKDF2_MAX_ITERATIONS})"
          );
        }
        Ok(Kdf::Pbkdf2 { iterations })
      }
      1 => {
        let iterations = iterations.context(
          "Bitwarden Argon2id settings carry no iteration count",
        )?;
        let memory_mib = memory_mib.context(
          "Bitwarden Argon2id settings carry no memory size",
        )?;
        let parallelism = parallelism.context(
          "Bitwarden Argon2id settings carry no parallelism",
        )?;
        if iterations == 0 || iterations > ARGON2_MAX_ITERATIONS {
          bail!(
            "Bitwarden Argon2id iteration count {iterations} is out of range (1..={ARGON2_MAX_ITERATIONS})"
          );
        }
        if memory_mib == 0 || memory_mib > ARGON2_MAX_MEMORY_MIB {
          bail!(
            "Bitwarden Argon2id memory {memory_mib} MiB is out of range (1..={ARGON2_MAX_MEMORY_MIB})"
          );
        }
        if parallelism == 0 || parallelism > ARGON2_MAX_PARALLELISM {
          bail!(
            "Bitwarden Argon2id parallelism {parallelism} is out of range (1..={ARGON2_MAX_PARALLELISM})"
          );
        }
        Ok(Kdf::Argon2id {
          iterations,
          memory_mib,
          parallelism,
        })
      }
      other => bail!("Unknown Bitwarden KDF type {other}"),
    }
  }
}

/// The account master key from the master password. The email is
/// the salt, normalized the way every Bitwarden client does
/// (trimmed, lowercased).
pub fn derive_master_key(
  password: &str,
  email: &str,
  kdf: &Kdf,
) -> mogh_error::anyhow::Result<MasterKey> {
  let email = email.trim().to_lowercase();
  let mut key = Zeroizing::new([0u8; 32]);
  match kdf {
    Kdf::Pbkdf2 { iterations } => pbkdf2_hmac_sha256(
      password.as_bytes(),
      email.as_bytes(),
      *iterations,
      &mut key,
    ),
    Kdf::Argon2id {
      iterations,
      memory_mib,
      parallelism,
    } => {
      let salt = Sha256::digest(email.as_bytes());
      let params = argon2::Params::new(
        memory_mib * 1024,
        *iterations,
        *parallelism,
        Some(key.len()),
      )
      .map_err(|e| anyhow!("Invalid Argon2id parameters: {e}"))?;
      argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
      )
      .hash_password_into(password.as_bytes(), &salt, &mut *key)
      .map_err(|e| anyhow!("Argon2id derivation failed: {e}"))?;
    }
  }
  Ok(key)
}

/// PBKDF2-HMAC-SHA256 for one output block (dkLen = hLen = 32),
/// which is all Bitwarden needs. Fifteen lines over `hmac` beat a
/// release candidate dependency.
fn pbkdf2_hmac_sha256(
  password: &[u8],
  salt: &[u8],
  iterations: u32,
  out: &mut [u8; 32],
) {
  let prf = HmacSha256::new_from_slice(password)
    .expect("HMAC takes any key length");
  let mut u = [0u8; 32];
  let mut mac = prf.clone();
  mac.update(salt);
  mac.update(&1u32.to_be_bytes());
  u.copy_from_slice(&mac.finalize().into_bytes());
  *out = u;
  for _ in 1..iterations {
    let mut mac = prf.clone();
    mac.update(&u);
    u.copy_from_slice(&mac.finalize().into_bytes());
    for (o, b) in out.iter_mut().zip(u) {
      *o ^= b;
    }
  }
}

/// The 64 byte stretched master key: HKDF-Expand of the master key
/// with `enc` (encryption half) and `mac` (authentication half).
pub fn stretch_master_key(
  master_key: &[u8; 32],
) -> mogh_error::anyhow::Result<SymmetricKey> {
  let hkdf = hkdf::Hkdf::<Sha256>::from_prk(master_key)
    .map_err(|_| anyhow!("Master key too short for HKDF"))?;
  let mut key = Zeroizing::new([0u8; 64]);
  hkdf
    .expand(b"enc", &mut key[..32])
    .map_err(|_| anyhow!("HKDF expand failed"))?;
  hkdf
    .expand(b"mac", &mut key[32..])
    .map_err(|_| anyhow!("HKDF expand failed"))?;
  Ok(key)
}

/// Exactly 64 bytes of key material as a [SymmetricKey].
pub fn symmetric_key_from(
  bytes: &[u8],
) -> mogh_error::anyhow::Result<SymmetricKey> {
  let mut key = Zeroizing::new([0u8; 64]);
  if bytes.len() != key.len() {
    bail!(
      "Bitwarden symmetric key has {} bytes, expected 64",
      bytes.len()
    );
  }
  key.copy_from_slice(bytes);
  Ok(key)
}

/// A Bitwarden `EncString` / `UnsignedSharedKey`: the encrypted
/// value primitive every vault field, key and organization key
/// travels as.
#[derive(Clone, PartialEq, Eq)]
pub enum EncString {
  /// Type 2, `AesCbc256_HmacSha256_B64`.
  Aes256CbcHmac {
    iv: [u8; 16],
    data: Vec<u8>,
    mac: [u8; 32],
  },
  /// Type 3, `Rsa2048_OaepSha256_B64`.
  Rsa2048OaepSha256 { data: Vec<u8> },
  /// Type 4, `Rsa2048_OaepSha1_B64` (what clients wrap
  /// organization keys with).
  Rsa2048OaepSha1 { data: Vec<u8> },
}

impl EncString {
  pub fn type_tag(&self) -> u8 {
    match self {
      Self::Aes256CbcHmac { .. } => 2,
      Self::Rsa2048OaepSha256 { .. } => 3,
      Self::Rsa2048OaepSha1 { .. } => 4,
    }
  }
}

impl FromStr for EncString {
  type Err = mogh_error::anyhow::Error;

  fn from_str(s: &str) -> Result<Self, Self::Err> {
    let (tag, rest) = s
      .trim()
      .split_once('.')
      .context("EncString carries no type tag")?;
    let parts = rest.split('|').collect::<Vec<_>>();
    let decode = |part: &str, what: &str| {
      BASE64.decode(part.as_bytes()).with_context(|| {
        format!("EncString {what} is not valid base64")
      })
    };
    match tag {
      "2" => {
        if parts.len() != 3 {
          bail!(
            "EncString type 2 needs iv|data|mac, got {} parts",
            parts.len()
          );
        }
        let iv: [u8; 16] = decode(parts[0], "iv")?
          .try_into()
          .map_err(|_| anyhow!("EncString iv is not 16 bytes"))?;
        let data = decode(parts[1], "data")?;
        let mac: [u8; 32] = decode(parts[2], "mac")?
          .try_into()
          .map_err(|_| anyhow!("EncString mac is not 32 bytes"))?;
        Ok(Self::Aes256CbcHmac { iv, data, mac })
      }
      "3" | "4" => {
        if parts.len() != 1 {
          bail!(
            "EncString type {tag} needs a single data part, got {}",
            parts.len()
          );
        }
        let data = decode(parts[0], "data")?;
        Ok(if tag == "3" {
          Self::Rsa2048OaepSha256 { data }
        } else {
          Self::Rsa2048OaepSha1 { data }
        })
      }
      "0" => bail!(
        "EncString type 0 (AES-CBC without a MAC) is deprecated by Bitwarden and not supported"
      ),
      "1" => bail!(
        "EncString type 1 (AES-128-CBC) was removed by Bitwarden and is not supported"
      ),
      "5" | "6" => bail!(
        "EncString type {tag} (RSA-OAEP with HMAC) is deprecated by Bitwarden and not supported"
      ),
      "7" => bail!(
        "EncString type 7: the account uses Bitwarden v2 encryption (COSE / XChaCha20-Poly1305), which is not supported yet"
      ),
      other => bail!("Unknown EncString type '{other}'"),
    }
  }
}

impl fmt::Display for EncString {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Aes256CbcHmac { iv, data, mac } => write!(
        f,
        "2.{}|{}|{}",
        BASE64.encode(iv),
        BASE64.encode(data),
        BASE64.encode(mac)
      ),
      Self::Rsa2048OaepSha256 { data } => {
        write!(f, "3.{}", BASE64.encode(data))
      }
      Self::Rsa2048OaepSha1 { data } => {
        write!(f, "4.{}", BASE64.encode(data))
      }
    }
  }
}

impl fmt::Debug for EncString {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    let len = match self {
      Self::Aes256CbcHmac { data, .. }
      | Self::Rsa2048OaepSha256 { data }
      | Self::Rsa2048OaepSha1 { data } => data.len(),
    };
    write!(f, "EncString(type {}, {len} bytes)", self.type_tag())
  }
}

/// Decrypt a type 2 EncString under a 64 byte key: MAC first
/// (constant time compare), then AES-256-CBC with PKCS7 padding.
pub fn decrypt_symmetric(
  enc: &EncString,
  key: &[u8; 64],
) -> mogh_error::anyhow::Result<Zeroizing<Vec<u8>>> {
  let EncString::Aes256CbcHmac { iv, data, mac } = enc else {
    bail!(
      "Expected an AES-CBC-HMAC (type 2) EncString, got type {}",
      enc.type_tag()
    );
  };
  let (enc_key, mac_key) = key.split_at(32);
  let mut hmac =
    HmacSha256::new_from_slice(mac_key).expect("32 byte MAC key");
  hmac.update(iv);
  hmac.update(data);
  hmac.verify_slice(mac).map_err(|_| {
    anyhow!(
      "EncString MAC check failed (wrong key, or the data was tampered with)"
    )
  })?;
  let plain = Aes256CbcDec::new_from_slices(enc_key, iv)
    .map_err(|_| anyhow!("Invalid AES key / iv length"))?
    .decrypt_padded_vec_mut::<Pkcs7>(data)
    .map_err(|_| anyhow!("EncString padding is invalid"))?;
  Ok(Zeroizing::new(plain))
}

/// [decrypt_symmetric] for text: the plaintext as a string, wiped
/// on drop like the bytes.
pub fn decrypt_symmetric_string(
  enc: &EncString,
  key: &[u8; 64],
) -> mogh_error::anyhow::Result<Zeroizing<String>> {
  let bytes = decrypt_symmetric(enc, key)?;
  // Checked in place: `String::from_utf8` would hand the bytes to
  // an error value that is never wiped.
  let text = std::str::from_utf8(&bytes)
    .map_err(|_| anyhow!("Decrypted EncString is not valid UTF-8"))?;
  Ok(Zeroizing::new(text.to_string()))
}

/// Encrypt as a type 2 EncString under a 64 byte key, with a
/// random iv.
pub fn encrypt_symmetric(
  plain: &[u8],
  key: &[u8; 64],
) -> mogh_error::anyhow::Result<EncString> {
  let iv: [u8; 16] = rand::random();
  let (enc_key, mac_key) = key.split_at(32);
  let data = Aes256CbcEnc::new_from_slices(enc_key, &iv)
    .map_err(|_| anyhow!("Invalid AES key / iv length"))?
    .encrypt_padded_vec_mut::<Pkcs7>(plain);
  let mut hmac =
    HmacSha256::new_from_slice(mac_key).expect("32 byte MAC key");
  hmac.update(&iv);
  hmac.update(&data);
  let mut mac = [0u8; 32];
  mac.copy_from_slice(&hmac.finalize().into_bytes());
  Ok(EncString::Aes256CbcHmac { iv, data, mac })
}

/// Unwrap the account's user key (64 B) from its master password
/// wrapped form, under the stretched master key.
pub fn decrypt_user_key(
  master_key: &[u8; 32],
  wrapped: &EncString,
) -> mogh_error::anyhow::Result<SymmetricKey> {
  let stretched = stretch_master_key(master_key)?;
  symmetric_key_from(&decrypt_symmetric(wrapped, &stretched)?)
}

/// The account's RSA-2048 private key. Zeroized on drop by `rsa`.
pub struct PrivateKey(rsa::RsaPrivateKey);

impl PrivateKey {
  /// Bitwarden stores the private key as PKCS#8 DER; PKCS#1 is
  /// accepted too.
  pub fn from_der(
    der: &[u8],
  ) -> mogh_error::anyhow::Result<PrivateKey> {
    rsa::RsaPrivateKey::from_pkcs8_der(der)
      .or_else(|_| rsa::RsaPrivateKey::from_pkcs1_der(der))
      .map(PrivateKey)
      .context("RSA private key is neither PKCS#8 nor PKCS#1 DER")
  }

  /// Unwrap a key shared with the account (an organization key):
  /// RSA-OAEP with SHA-1 (type 4) or SHA-256 (type 3), yielding a
  /// 64 byte symmetric key.
  pub fn decapsulate(
    &self,
    enc: &EncString,
  ) -> mogh_error::anyhow::Result<SymmetricKey> {
    let bytes = Zeroizing::new(
      match enc {
        EncString::Rsa2048OaepSha1 { data } => {
          self.0.decrypt(rsa::Oaep::new::<sha1::Sha1>(), data)
        }
        EncString::Rsa2048OaepSha256 { data } => {
          self.0.decrypt(rsa::Oaep::new::<rsa::sha2::Sha256>(), data)
        }
        EncString::Aes256CbcHmac { .. } => bail!(
          "Expected an RSA-OAEP (type 3 / 4) EncString, got type 2"
        ),
      }
      .map_err(|e| anyhow!("RSA-OAEP decryption failed: {e}"))?,
    );
    symmetric_key_from(&bytes)
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use data_encoding::HEXLOWER;

  fn hex(s: &str) -> Vec<u8> {
    HEXLOWER.decode(s.as_bytes()).unwrap()
  }

  fn key64(s: &str) -> SymmetricKey {
    symmetric_key_from(&hex(s)).unwrap()
  }

  // `openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt
  // pass:password -kdfopt salt:salt -kdfopt iter:N PBKDF2`
  #[test]
  fn pbkdf2_matches_openssl() {
    let mut out = [0u8; 32];
    pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut out);
    assert_eq!(
      HEXLOWER.encode(&out),
      "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
    pbkdf2_hmac_sha256(b"password", b"salt", 4096, &mut out);
    assert_eq!(
      HEXLOWER.encode(&out),
      "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
    );
  }

  // RFC 5869 test case 1, expand step only (our PRK is the master
  // key, never extracted).
  #[test]
  fn hkdf_expand_matches_rfc_5869() {
    let prk = hex(
      "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
    );
    let hkdf = hkdf::Hkdf::<Sha256>::from_prk(&prk).unwrap();
    let mut okm = [0u8; 42];
    hkdf.expand(&hex("f0f1f2f3f4f5f6f7f8f9"), &mut okm).unwrap();
    assert_eq!(
      HEXLOWER.encode(&okm),
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
  }

  // The whole master password chain, built with OpenSSL: PBKDF2 of
  // the password salted with the normalized email, HKDF `enc` /
  // `mac` halves, then a 64 byte user key AES-CBC encrypted under
  // the `enc` half with an HMAC over iv ‖ data under the `mac` half.
  const PASSWORD: &str = "correct horse battery staple";
  const USER_KEY: &str = "062b6456b8fe4a801e815c9780c1fc1bf921a134bfaa1020e874878662ffff0db27cd9bf57c8cde5f2144ab3fdc291e3dc3df4c4a127e7ea206e5e1dca226ffe";
  const WRAPPED_USER_KEY: &str = "2.rqfhxT5wusxXFtpcs9Oudw==|qqFasQqCQy5Pszu3mMzlj08/4mBQeiluAICxA2y8Xqzjoek30pO9GGGBRljYEnjOs/flxYP4WmwXzwBGMChtNYU2qiehJMGuqFZIhVKx2K4=|uFXPsTgudymZoWcPdEPuwS9LVdbMXVsSTuBZl/DNAdM=";

  #[test]
  fn master_key_chain_unwraps_the_user_key() {
    let kdf = Kdf::Pbkdf2 { iterations: 5000 };
    let master =
      derive_master_key(PASSWORD, "test.user@example.com", &kdf)
        .unwrap();
    assert_eq!(
      HEXLOWER.encode(&*master),
      "14c38bd409aa21f0570b4ef6e61f4af2da644e2b879acfdfbee317e27bfa1649"
    );
    let stretched = stretch_master_key(&master).unwrap();
    assert_eq!(
      HEXLOWER.encode(&stretched[..32]),
      "0b9a0f822bfdbbc1ed4f51d0e6395840d913adcc7d1d52b52117e03df4776724"
    );
    assert_eq!(
      HEXLOWER.encode(&stretched[32..]),
      "6e40776cf8d77e88225048856140b31325975d66698cea17383356c074251eb9"
    );
    let wrapped = WRAPPED_USER_KEY.parse::<EncString>().unwrap();
    let user_key = decrypt_user_key(&master, &wrapped).unwrap();
    assert_eq!(HEXLOWER.encode(&*user_key), USER_KEY);
    // The email is normalized before salting.
    let same =
      derive_master_key(PASSWORD, "  Test.User@Example.COM \n", &kdf)
        .unwrap();
    assert_eq!(*same, *master);
    // A wrong password fails the MAC, never yields garbage.
    let wrong =
      derive_master_key("hunter2", "test.user@example.com", &kdf)
        .unwrap();
    let e =
      decrypt_user_key(&wrong, &wrapped).unwrap_err().to_string();
    assert!(e.contains("MAC check failed"), "{e}");
  }

  #[test]
  fn values_decrypt_and_round_trip_under_the_user_key() {
    let user_key = key64(USER_KEY);
    // "hunter2 🔑" encrypted with OpenSSL under the user key.
    let value = "2.QQflNoNvKzyq5dFGZqOhFg==|TbSOh0ztchZyTIHz/p+tgQ==|1ZG3IlhLOkr++iBQgMZktH9J4UB8tbLlfAyOzrxpdog="
      .parse::<EncString>()
      .unwrap();
    assert_eq!(
      *decrypt_symmetric_string(&value, &user_key).unwrap(),
      "hunter2 🔑"
    );
    // Encrypting with a fresh iv decrypts back, and prints as the
    // wire form the server stores.
    let enc = encrypt_symmetric(b"", &user_key).unwrap();
    assert!(enc.to_string().starts_with("2."), "{enc}");
    assert_eq!(enc.to_string().parse::<EncString>().unwrap(), enc);
    assert!(decrypt_symmetric(&enc, &user_key).unwrap().is_empty());
    let enc =
      encrypt_symmetric("pässwörd".as_bytes(), &user_key).unwrap();
    assert_eq!(
      *decrypt_symmetric_string(&enc, &user_key).unwrap(),
      "pässwörd"
    );
    // Another key fails the MAC; so does a flipped ciphertext bit.
    let other = key64(&USER_KEY.chars().rev().collect::<String>());
    assert!(decrypt_symmetric(&enc, &other).is_err());
    let EncString::Aes256CbcHmac { iv, mut data, mac } = enc else {
      unreachable!()
    };
    data[0] ^= 1;
    let tampered = EncString::Aes256CbcHmac { iv, data, mac };
    let e = decrypt_symmetric(&tampered, &user_key)
      .unwrap_err()
      .to_string();
    assert!(e.contains("MAC check failed"), "{e}");
  }

  #[test]
  fn unsupported_enc_string_types_are_named() {
    for (input, expect) in [
      ("0.abc|def", "type 0"),
      ("1.abc|def|ghi", "type 1"),
      ("6.abc|def", "type 6"),
      ("7.abc", "v2 encryption"),
      ("9.abc", "Unknown EncString type"),
      ("nodot", "no type tag"),
      ("2.onlyone", "needs iv|data|mac"),
      ("2.!!!|def|ghi", "not valid base64"),
      ("4.a|b", "single data part"),
    ] {
      let e = input.parse::<EncString>().unwrap_err().to_string();
      assert!(e.contains(expect), "{input}: {e}");
    }
    let rsa = "4.AAAA".parse::<EncString>().unwrap();
    assert_eq!(rsa.type_tag(), 4);
    assert_eq!(format!("{rsa:?}"), "EncString(type 4, 3 bytes)");
    assert!(decrypt_symmetric(&rsa, &key64(USER_KEY)).is_err());
  }

  #[test]
  fn kdf_settings_are_bounded() {
    assert_eq!(
      Kdf::from_wire(0, Some(600_000), None, None).unwrap(),
      Kdf::Pbkdf2 {
        iterations: 600_000
      }
    );
    assert!(Kdf::from_wire(0, None, None, None).is_err());
    assert!(Kdf::from_wire(0, Some(0), None, None).is_err());
    assert!(Kdf::from_wire(0, Some(2_000_001), None, None).is_err());
    assert_eq!(
      Kdf::from_wire(1, Some(3), Some(64), Some(4)).unwrap(),
      Kdf::Argon2id {
        iterations: 3,
        memory_mib: 64,
        parallelism: 4
      }
    );
    assert!(Kdf::from_wire(1, Some(11), Some(64), Some(4)).is_err());
    assert!(Kdf::from_wire(1, Some(3), Some(2048), Some(4)).is_err());
    assert!(Kdf::from_wire(1, Some(3), Some(64), Some(17)).is_err());
    assert!(Kdf::from_wire(1, Some(3), None, Some(4)).is_err());
    assert!(Kdf::from_wire(2, Some(3), Some(64), Some(4)).is_err());
  }

  #[test]
  fn argon2id_derivation_is_deterministic_and_salted_by_email() {
    // Small parameters keep the test fast; Bitwarden's default is
    // 3 iterations, 64 MiB, parallelism 4.
    let kdf = Kdf::Argon2id {
      iterations: 1,
      memory_mib: 8,
      parallelism: 1,
    };
    let a =
      derive_master_key(PASSWORD, "a@example.com", &kdf).unwrap();
    let again =
      derive_master_key(PASSWORD, "A@Example.com ", &kdf).unwrap();
    assert_eq!(*a, *again);
    let b =
      derive_master_key(PASSWORD, "b@example.com", &kdf).unwrap();
    assert_ne!(*a, *b);
    let pbkdf2 = derive_master_key(
      PASSWORD,
      "a@example.com",
      &Kdf::Pbkdf2 { iterations: 1 },
    )
    .unwrap();
    assert_ne!(*a, *pbkdf2);
  }

  // A 2048 bit key generated with OpenSSL, as PKCS#8 and PKCS#1
  // DER, and a 64 byte organization key wrapped with `openssl
  // pkeyutl -encrypt -pkeyopt rsa_padding_mode:oaep -pkeyopt
  // rsa_oaep_md:sha1`.
  const RSA_PKCS8_DER: &str = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQCucWs/yXh1BykzFVYKWci4m2VorYfixowxtHkZECkNw3LAS78QlWkgk7cLCZhXpMefpe9gzEDPyjWlEGcrQNQcrnUxFyVLe/faL3T/AM2NLYch3E2TYVmIUcfBkxD3JxESMFEwEIVZsjlK0lUckl3ii5f2ZD+WoR4S65umCtrWwocPDEKz3rIn5gYssodGSGuHVpKbb+9yNYMmfXEC9watP6w4VcvJlgIIRA8EF+QHzLp8CVuQcal54JMzAPO3t+mcXSwLDsCP/jDTSVVIv7XFvw0pD4fobZXlOtlAz9nZIvnty4r1pZnz2zeir8VdXhOPr4zn0RCbsIXaBWw+dtsvAgMBAAECggEAJtrZdihEfeCd8yRl+UE9Xa0zPcklMsRhtrKJpKT+V/P4S8+zW5jEBT8RrtIwzhjEZBF8S7XDG+Vg5IbOTAqRFGBhdxE+O919e+pFJ4WAw1joOAkPeGvfGueIVFwTE9HuUfxUIR4U7cEuVLWbwpTxd4P7UaTLqxvxDGrRTP8u9lWYW5gcUhmg08yAWGZz35gtOwBhgR+dd/I5JyVLlYAUtDeP3B/WgZT1s00K7fjfKsF5OLoDHEHgwIT822KK9k//rilb/fhyIEeeuDkCWPFturIGcvP7biEBGzbEUqMGRCyS1QcVDOROa42OnwOjauuh6unqsG6a7JYX681rcRLQQQKBgQDoNoMA3qgJ/zemC/scymGdnc/8KnUqxBVatMG48bNguIKgYK1JJtRBMU+3NLUfKPW7NcsZzuZhIV9Ctv6AATN6WCOvA4zSRQVF0E4gfKKlpN4UGlSQtAfIgJoLEWTJ5wzZ/7RSVvlCD7SZLHXiQjWQCUSIUKmzG5hDoTSe/7iNQQKBgQDAT/cjZuwx6lAcOazuwgO+brXeNCQIJRhO7puxJNC9mYpEC8jEjQmdsMEK4fhTAfSpbREKODgGO2pXvz/ITnF1nvYrQZDReab1KyD4srA9yNQdlElVx/dLxX0U1fIiyTN9oTn4SO1mqzdxY8x28+0yZZ4VqCamEy3qw/e9Kd6cbwKBgQCSdadEyipkO8NmiFH2g7LzzZBbtI+3zHrHfhBdTJzdmSJScwd4hvQCtk5X9/dw0s3CKRiTi4qEop7Jnk+AfsFwHd1LykpsaLn9oXdVSCbxoL2tIjpKFjJ+hJYj+vF94quZZ4zdDhwiTXOT1JX5gdb0pNPDwlR2MiZkKW3eBt3owQKBgFnH+1Tnw/U5stS6iGWe5iiNfxKRvRCgYMzY0I7O5TTe7ZH+/mfkgEzCLB1siYYXL6W5aW8f9+fQ7UCx5JEbLhT/dWWUYoupA60JyYbRxT3S+FQm2mXVyTnypQaJK1XaINPR5UJoqYx4+pVRRi9yiZYxoq/xpLl70r/7ZTlGxsq5AoGBAI7twcUoVzcfL57CIEwC7QLbeTP6UIEP0LqtndB27HtxhaU/DyuawWVrnGDv2BBSd8lQgOMhpLi1JNnHj8rwsRDVzawMtH8XCNRDNYWpTWeyABRmmnS9T/9eiWTZ0bMo4kVVI/TISlCBshYTuxNd7sLIbOq9bVS1OIfa5m3gkuuc";
  const RSA_PKCS1_DER: &str = "MIIEpAIBAAKCAQEArnFrP8l4dQcpMxVWClnIuJtlaK2H4saMMbR5GRApDcNywEu/EJVpIJO3CwmYV6THn6XvYMxAz8o1pRBnK0DUHK51MRclS3v32i90/wDNjS2HIdxNk2FZiFHHwZMQ9ycREjBRMBCFWbI5StJVHJJd4ouX9mQ/lqEeEuubpgra1sKHDwxCs96yJ+YGLLKHRkhrh1aSm2/vcjWDJn1xAvcGrT+sOFXLyZYCCEQPBBfkB8y6fAlbkHGpeeCTMwDzt7fpnF0sCw7Aj/4w00lVSL+1xb8NKQ+H6G2V5TrZQM/Z2SL57cuK9aWZ89s3oq/FXV4Tj6+M59EQm7CF2gVsPnbbLwIDAQABAoIBACba2XYoRH3gnfMkZflBPV2tMz3JJTLEYbayiaSk/lfz+EvPs1uYxAU/Ea7SMM4YxGQRfEu1wxvlYOSGzkwKkRRgYXcRPjvdfXvqRSeFgMNY6DgJD3hr3xrniFRcExPR7lH8VCEeFO3BLlS1m8KU8XeD+1Gky6sb8Qxq0Uz/LvZVmFuYHFIZoNPMgFhmc9+YLTsAYYEfnXfyOSclS5WAFLQ3j9wf1oGU9bNNCu343yrBeTi6AxxB4MCE/NtiivZP/64pW/34ciBHnrg5AljxbbqyBnLz+24hARs2xFKjBkQsktUHFQzkTmuNjp8Do2rroerp6rBumuyWF+vNa3ES0EECgYEA6DaDAN6oCf83pgv7HMphnZ3P/Cp1KsQVWrTBuPGzYLiCoGCtSSbUQTFPtzS1Hyj1uzXLGc7mYSFfQrb+gAEzelgjrwOM0kUFRdBOIHyipaTeFBpUkLQHyICaCxFkyecM2f+0Ulb5Qg+0mSx14kI1kAlEiFCpsxuYQ6E0nv+4jUECgYEAwE/3I2bsMepQHDms7sIDvm613jQkCCUYTu6bsSTQvZmKRAvIxI0JnbDBCuH4UwH0qW0RCjg4BjtqV78/yE5xdZ72K0GQ0Xmm9Ssg+LKwPcjUHZRJVcf3S8V9FNXyIskzfaE5+EjtZqs3cWPMdvPtMmWeFagmphMt6sP3vSnenG8CgYEAknWnRMoqZDvDZohR9oOy882QW7SPt8x6x34QXUyc3ZkiUnMHeIb0ArZOV/f3cNLNwikYk4uKhKKeyZ5PgH7BcB3dS8pKbGi5/aF3VUgm8aC9rSI6ShYyfoSWI/rxfeKrmWeM3Q4cIk1zk9SV+YHW9KTTw8JUdjImZClt3gbd6MECgYBZx/tU58P1ObLUuohlnuYojX8Skb0QoGDM2NCOzuU03u2R/v5n5IBMwiwdbImGFy+luWlvH/fn0O1AseSRGy4U/3VllGKLqQOtCcmG0cU90vhUJtpl1ck58qUGiStV2iDT0eVCaKmMePqVUUYvcomWMaKv8aS5e9K/+2U5RsbKuQKBgQCO7cHFKFc3Hy+ewiBMAu0C23kz+lCBD9C6rZ3Qdux7cYWlPw8rmsFla5xg79gQUnfJUIDjIaS4tSTZx4/K8LEQ1c2sDLR/FwjUQzWFqU1nsgAUZpp0vU//Xolk2dGzKOJFVSP0yEpQgbIWE7sTXe7CyGzqvW1UtTiH2uZt4JLrnA==";
  const ORG_KEY: &str = "69127a43e8bb5c9b13f14128ba64fc65fb4fc4c3eb7f159f4e0d2753f8dffd4b6e3d607fad237324e8b2cfe1d4fc86a94c24f6354ca247df27bc47ea031d6b2d";
  const WRAPPED_ORG_KEY: &str = "4.oSn7YH5fuw97D6HTdZ3q4qZlCGhgEs/UegbSehz63NyRSyk2sAH7R9LT5kEYDoCJ2ZvN57aZZN5Iph49hrxbqXlSLwP2MocL6QTnQgvCu+leZLjJ4zYFVszbc4Y3tKgIxRLkNgzh5eHCT06uLg+Ml36f/NkrAa8iMFfRZldkHPlrGlzPqlzCzbRCghVXdHItMGmVQ77/64MKdvyEWGFk/YKtKriO2MfjMGpBOOzse+zrSTM7iv84WsRpgUMibYfEKwr7XoBdqR7vlIBqmQ1j86C1aO8PZGCNV/eMxjdAq10al15zE+l3QqjBQ/viZDb0KOmQoLeo2cJGoj4V/Wnt2A==";

  #[test]
  fn organization_keys_unwrap_with_rsa_oaep_sha1() {
    let wrapped = WRAPPED_ORG_KEY.parse::<EncString>().unwrap();
    for der in [RSA_PKCS8_DER, RSA_PKCS1_DER] {
      let private_key =
        PrivateKey::from_der(&BASE64.decode(der.as_bytes()).unwrap())
          .unwrap();
      let org_key = private_key.decapsulate(&wrapped).unwrap();
      assert_eq!(HEXLOWER.encode(&*org_key), ORG_KEY);
      // A symmetric EncString is not a shared key.
      assert!(
        private_key
          .decapsulate(
            &WRAPPED_USER_KEY.parse::<EncString>().unwrap()
          )
          .is_err()
      );
    }
    assert!(PrivateKey::from_der(b"not a key").is_err());
    // Corrupted ciphertext fails OAEP decoding rather than
    // yielding bytes.
    let EncString::Rsa2048OaepSha1 { mut data } = wrapped else {
      unreachable!()
    };
    data[10] ^= 0xff;
    let private_key = PrivateKey::from_der(
      &BASE64.decode(RSA_PKCS8_DER.as_bytes()).unwrap(),
    )
    .unwrap();
    assert!(
      private_key
        .decapsulate(&EncString::Rsa2048OaepSha1 { data })
        .is_err()
    );
  }
}
