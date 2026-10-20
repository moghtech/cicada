//! The credential of a Cicada provider (another Cicada Core), and
//! its endpoint rule. Pure: no network. The write handlers and the
//! runtime client share these parsers, so a credential (or a
//! `token_path` file) that does not parse is never sent.
//!
//! The auth mode follows `credential_id`, like Vault's AppRole:
//! - set: the remote api key (`K_…_K`), and the credential is its
//!   secret (`S_…_S`), exchanged for short-lived api tokens.
//! - null: the credential is the private key of a signing key of
//!   the remote user, and every request is signed.
//! - a workload identity (`jwt_path`, no credential): the token
//!   file's JWT is exchanged at the remote's `/auth/token` for a
//!   short-lived Cicada token (a trusted issuer rule there names
//!   the workload user).
//!
//! No error here ever contains the credential it refuses.

use axum::http::StatusCode;
use mogh_encryption::Zeroizing;
use mogh_error::AddStatusCodeError as _;
use mogh_error::anyhow::{self, anyhow};
use mogh_pki::{
  EncodedKeyPair, Pkcs8PrivateKey, PkiKind, WrongKeyAlgorithm,
};
use secrecy::{ExposeSecret as _, SecretString};
use sha2::{Digest as _, Sha256};

/// A key id / secret is `K_` / `S_` + alphanumerics (and `_`) +
/// `_K` / `_S`. The key id travels as a header, so the charset
/// keeps it header safe.
const MAX_API_KEY_PART_LEN: usize = 256;

/// A parsed Cicada provider credential.
pub enum CicadaAuth {
  /// Exchanged for api tokens at the remote's
  /// `/write/CreateApiToken`, which is the only place the secret
  /// travels to.
  ApiKey { key: String, secret: SecretString },
  /// Signs every request, for the host of the remote Core.
  SigningKey {
    /// The signing key's pair (Ed25519). Its public key (base64
    /// spki der) is not secret: sent with every request, and named
    /// in probe errors so an admin can check it is the one
    /// registered on the remote.
    keys: EncodedKeyPair,
  },
  /// The workload identity token file, exchanged at the remote's
  /// `/auth/token` (RFC 8693) for a short-lived Cicada token, read
  /// on every exchange: the platform rotates it.
  Workload { jwt_path: String },
}

/// Redacted: the credential is secret material.
impl std::fmt::Debug for CicadaAuth {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      CicadaAuth::ApiKey { .. } => {
        f.write_str("CicadaAuth::ApiKey(<redacted>)")
      }
      CicadaAuth::SigningKey { .. } => {
        f.write_str("CicadaAuth::SigningKey(<redacted>)")
      }
      CicadaAuth::Workload { jwt_path } => {
        write!(f, "CicadaAuth::Workload({jwt_path:?})")
      }
    }
  }
}

impl CicadaAuth {
  /// Parse the stored / requested `credential_id` and the
  /// credential (the decrypted inline value, or the `token_path`
  /// file's contents).
  pub fn parse(
    credential_id: Option<&str>,
    credential: &SecretString,
  ) -> anyhow::Result<CicadaAuth> {
    let credential = credential.expose_secret().trim();
    match credential_id.map(str::trim).filter(|id| !id.is_empty()) {
      Some(key) => {
        validate_api_key_id(key)?;
        validate_api_secret(credential)?;
        Ok(CicadaAuth::ApiKey {
          key: key.to_string(),
          secret: SecretString::from(credential.to_string()),
        })
      }
      None => {
        let private_key = parse_signing_key(credential)?;
        let keys = EncodedKeyPair::from_private_key(
          PkiKind::Signature,
          private_key.as_str(),
        )
        .map_err(|_| anyhow!(SIGNING_KEY_FORMAT))?;
        Ok(CicadaAuth::SigningKey { keys })
      }
    }
  }

  /// A digest identifying the credential (never the credential
  /// itself), keying the token cache and the auth backoff: a new
  /// secret / key is a new slot, so a corrected credential is never
  /// served an old token, nor blocked by the old one's backoff.
  pub fn fingerprint(&self) -> [u8; 32] {
    let mut hasher = Sha256::new();
    match self {
      CicadaAuth::ApiKey { key, secret } => {
        hasher.update(b"cicada-api-key\n");
        hasher.update(key.as_bytes());
        hasher.update(b"\n");
        hasher.update(secret.expose_secret().as_bytes());
      }
      CicadaAuth::SigningKey { keys } => {
        hasher.update(b"cicada-signing-key\n");
        hasher.update(keys.public.as_bytes());
      }
      // The file, not its contents: a rotated token is the same
      // identity, and keeps its slot.
      CicadaAuth::Workload { jwt_path } => {
        hasher.update(b"cicada-workload\n");
        hasher.update(jwt_path.as_bytes());
      }
    }
    hasher.finalize().into()
  }
}

/// What the write handlers encrypt: the trimmed api secret (api key
/// mode), or the signing key re-encoded as base64 pkcs8 der (so PEM
/// and one line PEM pastes are stored in one canonical form).
pub fn canonical_credential(
  credential_id: Option<&str>,
  credential: &str,
) -> anyhow::Result<Zeroizing<String>> {
  let credential = credential.trim();
  match credential_id.map(str::trim).filter(|id| !id.is_empty()) {
    Some(key) => {
      validate_api_key_id(key)?;
      validate_api_secret(credential)?;
      Ok(Zeroizing::new(credential.to_string()))
    }
    None => {
      let private_key = parse_signing_key(credential)?;
      Ok(Zeroizing::new(private_key.as_str().to_string()))
    }
  }
}

/// A remote api key id: `K_` + alphanumerics / `_` + `_K`.
pub fn validate_api_key_id(key: &str) -> anyhow::Result<()> {
  if !is_api_key_part(key, "K_", "_K") {
    return Err(anyhow!(
      "'credential_id' must be the remote api key (K_…_K), or \
      empty to authenticate with a signing key"
    ));
  }
  Ok(())
}

fn validate_api_secret(secret: &str) -> anyhow::Result<()> {
  if secret.contains(':')
    || secret.contains("_KS_")
    || secret.starts_with("K_")
  {
    return Err(anyhow!(
      "The credential holds only the api secret (S_…_S): the api \
      key (K_…_K) goes in 'credential_id'"
    ));
  }
  if !is_api_key_part(secret, "S_", "_S") {
    return Err(anyhow!(
      "With 'credential_id' set, the credential is the remote api \
      key's secret (S_…_S)"
    ));
  }
  Ok(())
}

fn is_api_key_part(value: &str, prefix: &str, suffix: &str) -> bool {
  (prefix.len() + suffix.len() + 1..=MAX_API_KEY_PART_LEN)
    .contains(&value.len())
    && value.starts_with(prefix)
    && value.ends_with(suffix)
    && value
      .bytes()
      .all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

const SIGNING_KEY_FORMAT: &str = "Without 'credential_id', the \
  credential is the private key of a signing key of the remote \
  user (base64 PKCS#8 der as the remote's Create Signing Key \
  returns it, or PEM)";

/// What a signing key from before signed requests were Ed25519
/// signatures is told: it is an X25519 key, which no remote verifies
/// a request with anymore.
const SIGNING_KEY_X25519: &str = "The credential is an X25519 \
  private key: signing keys are Ed25519 keys now, and the ones made \
  before no longer sign requests. Create a new signing key on the \
  remote and use its private key";

/// The private key of a signing key (Ed25519), in its canonical form
/// (base64 pkcs8 der): parsed from base64 pkcs8 der, PEM, or PEM
/// whose line breaks were lost (a browser strips them from a pasted
/// `<input>`). The raw key form (32 characters or fewer, used as the
/// key itself) is refused: a mis-pasted short secret would otherwise
/// silently become a guessable key.
fn parse_signing_key(
  credential: &str,
) -> anyhow::Result<Pkcs8PrivateKey> {
  let credential = credential.trim();
  if credential.starts_with("K_")
    || credential.starts_with("S_")
    || credential.contains(":S_")
  {
    return Err(anyhow!(
      "The credential looks like an api key: set 'credential_id' to \
      the key (K_…_K) and the credential to its secret (S_…_S)"
    ));
  }
  let body =
    if let Some(rest) = credential.strip_prefix("-----BEGIN ") {
      let (label, rest) = rest
        .split_once("-----")
        .ok_or_else(|| anyhow!(SIGNING_KEY_FORMAT))?;
      if label.trim() == "PUBLIC KEY" {
        return Err(anyhow!(
          "The credential is a public key: paste the signing key's \
        private key"
        ));
      }
      if label.trim() != "PRIVATE KEY" {
        return Err(anyhow!(
          "The credential is not a PKCS#8 Ed25519 private key"
        ));
      }
      let body = rest
        .split("-----END")
        .next()
        .ok_or_else(|| anyhow!(SIGNING_KEY_FORMAT))?;
      Zeroizing::new(
        body
          .chars()
          .filter(|c| !c.is_ascii_whitespace())
          .collect::<String>(),
      )
    } else {
      Zeroizing::new(
        credential
          .chars()
          .filter(|c| !c.is_ascii_whitespace())
          .collect::<String>(),
      )
    };
  if body.len() <= 32 {
    return Err(anyhow!(
      "A raw key is not accepted: {SIGNING_KEY_FORMAT}"
    ));
  }
  // The spki der prefix of an Ed25519 public key, or of an X25519
  // one (a signing key from before they were Ed25519 keys).
  if body.starts_with("MCowBQYDK2VwAyEA")
    || body.starts_with("MCowBQYDK2VuAyEA")
  {
    return Err(anyhow!(
      "The credential is a public key: paste the signing key's \
      private key"
    ));
  }
  // Never the parser's own error: it must not echo the credential.
  Pkcs8PrivateKey::from_maybe_raw_bytes(PkiKind::Signature, &body)
    .map_err(|e| {
      if e.is::<WrongKeyAlgorithm>() {
        anyhow!(SIGNING_KEY_X25519)
      } else {
        anyhow!(SIGNING_KEY_FORMAT)
      }
    })
}

/// A Cicada provider endpoint: an absolute `https://` (or
/// `http://`, for in-cluster setups: see [warn_http]) url with a
/// host, and no query or fragment. Never a local path or `file://`.
/// A path prefix is fine (a reverse proxy must strip it: Core
/// serves its api at the root). Userinfo is
/// [crate::clients::ensure_endpoint_no_userinfo]'s to refuse.
pub fn ensure_cicada_endpoint(
  endpoint: &str,
) -> mogh_error::Result<()> {
  let refuse = |message: &str| {
    Err(anyhow!("{message}").status_code(StatusCode::BAD_REQUEST))
  };
  let Ok(url) = reqwest::Url::parse(endpoint.trim()) else {
    return refuse(
      "A Cicada provider endpoint must be the remote Core's \
      address, eg. https://cicada.example.com",
    );
  };
  if !matches!(url.scheme(), "https" | "http") {
    return refuse(
      "A Cicada provider endpoint must be an https:// (or http://) \
      url, never a local path",
    );
  }
  if url.host_str().is_none_or(str::is_empty) {
    return refuse("A Cicada provider endpoint must name a host");
  }
  if url.query().is_some() || url.fragment().is_some() {
    return refuse(
      "A Cicada provider endpoint must not carry a query or a \
      fragment",
    );
  }
  Ok(())
}

/// The warning for a provider reached over plain http (allowed,
/// for in-cluster setups), None for any other endpoint: `travels`
/// names what crosses the hop unencrypted, where responses can be
/// forged too. `what` names the provider. Shared by every provider
/// kind that warns ([warn_http] for the Cicada kinds).
pub fn plain_http_warning(
  what: &str,
  endpoint: &str,
  travels: &str,
) -> Option<String> {
  endpoint
    .trim()
    .to_ascii_lowercase()
    .starts_with("http://")
    .then(|| {
      format!(
        "{what} uses plain http: {travels} travel unencrypted, and \
        responses can be forged (use https)"
      )
    })
}

/// Warn of a Cicada provider over plain http (allowed, like for
/// Vault, for in-cluster setups): what it transfers (`content`:
/// secret values, file contents) travels unencrypted and can be
/// forged on the path, and in api key mode the api secret and
/// tokens too. `what` names the provider in the log.
pub fn warn_http(
  what: &str,
  endpoint: &str,
  credential_id: Option<&str>,
  content: &str,
) {
  let travels =
    if credential_id.is_some_and(|id| !id.trim().is_empty()) {
      format!("the api secret, the api tokens and the {content}")
    } else {
      format!("the {content}")
    };
  if let Some(warning) = plain_http_warning(what, endpoint, &travels)
  {
    warn!("{warning}");
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn secret(value: &str) -> SecretString {
    SecretString::from(value.to_string())
  }

  fn assert_refused_without_echo(
    credential_id: Option<&str>,
    credential: &str,
  ) -> String {
    let err = CicadaAuth::parse(credential_id, &secret(credential))
      .expect_err(credential);
    let message = format!("{err:#}");
    if credential.len() > 4 {
      assert!(
        !message.contains(credential),
        "error echoes the input: {message}"
      );
    }
    assert!(
      canonical_credential(credential_id, credential).is_err(),
      "canonical accepted {credential}"
    );
    message
  }

  #[test]
  fn api_key_mode_parses_key_and_secret() {
    let auth =
      CicadaAuth::parse(Some("K_abc123_K"), &secret(" S_def456_S\n"))
        .unwrap();
    let CicadaAuth::ApiKey { key, secret: s } = &auth else {
      panic!("not api key mode");
    };
    assert_eq!(key, "K_abc123_K");
    assert_eq!(s.expose_secret(), "S_def456_S");
    assert_eq!(
      *canonical_credential(Some("K_abc123_K"), " S_def456_S ")
        .unwrap(),
      "S_def456_S"
    );
    // Test fixtures carry underscores inside.
    assert!(
      CicadaAuth::parse(
        Some("K_test_token_key_K"),
        &secret("S_test_token_secret_S")
      )
      .is_ok()
    );
  }

  #[test]
  fn api_key_mode_refuses_bad_forms_without_echo() {
    let combined = assert_refused_without_echo(
      Some("K_abc_K"),
      "K_abc_K:S_secret123_S",
    );
    assert!(combined.contains("credential_id"), "{combined}");
    assert_refused_without_echo(Some("K_abc_K"), "K_abcS_secret_S");
    assert_refused_without_echo(Some("K_abc_K"), "hunter2hunter2");
    assert_refused_without_echo(Some("K_abc_K"), "S_with space_S");
    // A bad key id.
    assert!(
      CicadaAuth::parse(Some("role-id"), &secret("S_x_S")).is_err()
    );
    assert!(validate_api_key_id("K_bad-char_K").is_err());
    assert!(validate_api_key_id("K__K").is_err());
    assert!(validate_api_key_id("K_ok_K").is_ok());
  }

  #[test]
  fn signing_key_mode_accepts_der_pem_and_one_line_pem() {
    let pair = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let der = pair.private.as_str().to_string();
    let pem = pair.private.as_pem();
    let one_line = pem.replace('\n', "");
    let canonical = canonical_credential(None, &der).unwrap();
    // Stored as the remote's Create Signing Key returns it.
    assert_eq!(*canonical, der);
    for form in [&der, &pem, &one_line] {
      let auth = CicadaAuth::parse(None, &secret(form)).unwrap();
      let CicadaAuth::SigningKey { keys } = &auth else {
        panic!("not signing key mode");
      };
      assert_eq!(keys.public, pair.public);
      assert!(keys.private == pair.private);
      assert_eq!(
        *canonical_credential(None, form).unwrap(),
        *canonical
      );
      // An empty credential_id is signing key mode too.
      assert!(CicadaAuth::parse(Some(" "), &secret(form)).is_ok());
    }
  }

  #[test]
  fn signing_key_mode_refuses_bad_forms_without_echo() {
    let pair = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let raw = assert_refused_without_echo(None, "shortkey");
    assert!(raw.contains("raw key"), "{raw}");
    let public =
      assert_refused_without_echo(None, pair.public.as_str());
    assert!(public.contains("public key"), "{public}");
    let public_pem =
      assert_refused_without_echo(None, &pair.public.as_pem());
    assert!(public_pem.contains("public key"), "{public_pem}");
    let api = assert_refused_without_echo(None, "S_secret123456_S");
    assert!(api.contains("credential_id"), "{api}");
    assert_refused_without_echo(None, "K_key_K:S_secret_S");
    assert_refused_without_echo(
      None,
      "-----BEGIN EC PRIVATE KEY-----\nabcdefghijklmnopqrstuvwxyz0123456789\n-----END EC PRIVATE KEY-----",
    );
    assert_refused_without_echo(
      None,
      "this is certainly not a base64 private key at all",
    );
    // A signing key from before they were Ed25519 keys: an X25519
    // key, which is told so (in every form), and so is its public
    // key.
    let x25519 = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
    for form in [
      x25519.private.as_str().to_string(),
      x25519.private.as_pem(),
      x25519.private.as_pem().replace('\n', ""),
    ] {
      let refused = assert_refused_without_echo(None, &form);
      assert!(refused.contains("X25519"), "{refused}");
      assert!(refused.contains("Ed25519"), "{refused}");
    }
    let public =
      assert_refused_without_echo(None, x25519.public.as_str());
    assert!(public.contains("public key"), "{public}");
  }

  #[test]
  fn fingerprints_differ_per_credential() {
    let a =
      CicadaAuth::parse(Some("K_a_K"), &secret("S_a_S")).unwrap();
    let b =
      CicadaAuth::parse(Some("K_a_K"), &secret("S_b_S")).unwrap();
    let c =
      CicadaAuth::parse(Some("K_b_K"), &secret("S_a_S")).unwrap();
    assert_ne!(a.fingerprint(), b.fingerprint());
    assert_ne!(a.fingerprint(), c.fingerprint());
    assert_eq!(
      a.fingerprint(),
      CicadaAuth::parse(Some("K_a_K"), &secret("S_a_S"))
        .unwrap()
        .fingerprint()
    );
  }

  #[test]
  fn endpoint_rules() {
    for (endpoint, ok) in [
      ("https://cicada.example.com", true),
      ("https://cicada.example.com/prefix/", true),
      ("HTTPS://cicada.example.com", true),
      ("http://cicada.example.com", true),
      ("file:///var/lib/cicada", false),
      ("/var/lib/cicada", false),
      ("cicada.example.com", false),
      ("https://cicada.example.com/?q=1", false),
      ("https://cicada.example.com/#f", false),
      ("ssh://cicada.example.com", false),
    ] {
      assert_eq!(
        ensure_cicada_endpoint(endpoint).is_ok(),
        ok,
        "{endpoint}"
      );
    }
  }
}
