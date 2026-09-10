use std::{path::PathBuf, sync::OnceLock};

use anyhow::Context as _;
use mogh_pki::{RotatableKeyPair, SpkiPublicKey};
use serde::{Deserialize, Deserializer};
use tracing::warn;

/// The loader's configuration, read from the environment (the
/// `CICADA_...` variables) on the first [crate::load] /
/// [crate::cicada].
///
/// Non-exhaustive: it is only ever built by deserializing the
/// environment, so new variables can be added without breaking
/// dependents.
#[derive(Debug, Deserialize)]
#[non_exhaustive]
pub struct Env {
  /// Address of Cicada Core. Required, either under this name or
  /// its alias `CICADA_ADDRESS` (see [Env::core_address]).
  #[serde(default)]
  pub cicada_core_address: String,
  /// Alias of `CICADA_CORE_ADDRESS`, the same one periphery
  /// accepts. Merged by [Env::core_address], not by a serde alias:
  /// with an alias, envy fails to parse the environment when both
  /// variables are set.
  #[serde(default)]
  pub cicada_address: String,
  /// Allow the loader to connect to Core
  /// without validating the Core certs
  #[serde(default)]
  pub cicada_core_tls_insecure_skip_verify: bool,
  /// Specify the core public key to use with authentication signature.
  /// If not specified, will be retrieved from the Core '/public_key' route.
  #[serde(default)]
  pub cicada_core_public_key: String,
  /// Seconds to wait for a connection to Core. Default: `5`.
  #[serde(default = "default_connect_timeout_secs")]
  pub cicada_core_connect_timeout_secs: u64,
  /// Seconds to wait for a Core response. Default: `10`.
  #[serde(default = "default_request_timeout_secs")]
  pub cicada_core_request_timeout_secs: u64,
  /// Private key to use with Noise handshake to authenticate with Cicada Core.
  ///
  /// Supports openssl generated pem file, `openssl genpkey -algorithm X25519 -out private.key`.
  /// To load from file, use `private_key = "file:/path/to/private.key"`.
  ///
  /// If a file is specified and does not exist, will try to generate one at the path
  /// and use it going forward.
  ///
  /// Default: file:/config/keys/cperiphery.key
  #[serde(default = "default_private_key")]
  pub cicada_private_key: String,
  /// Provide an onboarding key to use with the new Device
  /// creation flow.
  pub cicada_onboarding_key: Option<String>,
  /// Set `CICADA_ONBOARDING_KEY` with file
  pub cicada_onboarding_key_file: Option<PathBuf>,
  /// The device name to onboard as.
  /// Note. This name is only used during onboarding.
  /// Every device needs a unique name paired with public key.
  pub cicada_device_name: Option<String>,
  /// The source ip whitelist to onboard the device with (CIDR
  /// ranges / bare ips, comma separated). Only used during
  /// onboarding; empty inherits the onboarding key's whitelist.
  #[serde(default, deserialize_with = "deserialize_list")]
  pub cicada_device_cidr_whitelist: Vec<String>,
  /// The secret environments [crate::load] interpolates with when
  /// given none ([crate::load_from_env]), in order (later
  /// environments win on secret name collisions), comma separated.
  /// The device must be granted them by policy. Default: none.
  #[serde(default, deserialize_with = "deserialize_list")]
  pub cicada_environments: Vec<String>,
}

impl Env {
  /// The configured Core address: `CICADA_CORE_ADDRESS`, or its
  /// alias `CICADA_ADDRESS`. When both are set the canonical one
  /// wins and the other is reported, rather than failing the load
  /// over a duplicate.
  pub fn core_address(&self) -> anyhow::Result<&str> {
    match (
      self.cicada_core_address.trim(),
      self.cicada_address.trim(),
    ) {
      ("", "") => Err(anyhow::anyhow!(
        "CICADA_CORE_ADDRESS is not set (alias: CICADA_ADDRESS)"
      )),
      (canonical, "") => Ok(canonical),
      ("", alias) => Ok(alias),
      (canonical, alias) => {
        warn!(
          "Both CICADA_CORE_ADDRESS and CICADA_ADDRESS are set | using CICADA_CORE_ADDRESS ({canonical}), ignoring {alias}"
        );
        Ok(canonical)
      }
    }
  }
}

fn default_private_key() -> String {
  String::from("file:/config/keys/cperiphery.key")
}

fn default_connect_timeout_secs() -> u64 {
  5
}

fn default_request_timeout_secs() -> u64 {
  10
}

/// A comma separated list, entries trimmed and empties dropped
/// (`"base, prod"` and `"base,prod,"` both give `["base", "prod"]`).
fn deserialize_list<'de, D>(
  deserializer: D,
) -> Result<Vec<String>, D::Error>
where
  D: Deserializer<'de>,
{
  let raw = String::deserialize(deserializer)?;
  Ok(split_list(&raw))
}

fn split_list(raw: &str) -> Vec<String> {
  raw
    .split(',')
    .map(str::trim)
    .filter(|entry| !entry.is_empty())
    .map(String::from)
    .collect()
}

/// First call wins: the pair is parsed once per process, and later
/// calls return the cached pair regardless of `spec` (there is only
/// the one env). Errors instead of panicking — this is a library,
/// so a malformed CICADA_PRIVATE_KEY must surface through the
/// caller's Result, not abort the host process.
pub(crate) fn cperiphery_keys(
  spec: &str,
) -> anyhow::Result<&'static RotatableKeyPair> {
  static PERIPHERY_KEYS: OnceLock<RotatableKeyPair> = OnceLock::new();
  if let Some(keys) = PERIPHERY_KEYS.get() {
    return Ok(keys);
  }
  let keys = RotatableKeyPair::from_private_key_spec(
    mogh_pki::PkiKind::OneWay,
    spec,
  )
  .context("Invalid CICADA_PRIVATE_KEY")?;
  Ok(PERIPHERY_KEYS.get_or_init(|| keys))
}

/// See [cperiphery_keys]: first call wins, errors over panics.
pub(crate) fn core_public_key(
  spec: &str,
) -> anyhow::Result<Option<&'static SpkiPublicKey>> {
  static CORE_PUBLIC_KEY: OnceLock<Option<SpkiPublicKey>> =
    OnceLock::new();
  if let Some(key) = CORE_PUBLIC_KEY.get() {
    return Ok(key.as_ref());
  }
  let key = if spec.is_empty() {
    None
  } else {
    Some(
      SpkiPublicKey::from_spec(spec)
        .context("Invalid CICADA_CORE_PUBLIC_KEY")?,
    )
  };
  Ok(CORE_PUBLIC_KEY.get_or_init(|| key).as_ref())
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn environments_list_is_comma_split_and_trimmed() {
    assert_eq!(split_list("base, prod,"), ["base", "prod"]);
    assert!(split_list("").is_empty());
    assert!(split_list(" , ").is_empty());
  }

  #[test]
  fn core_address_accepts_the_alias() {
    let env = |vars: &[(&str, &str)]| {
      envy::from_iter::<_, Env>(
        vars
          .iter()
          .map(|(k, v)| (k.to_string(), v.to_string()))
          .collect::<Vec<_>>(),
      )
      .unwrap()
    };
    // Canonical alone.
    assert_eq!(
      env(&[(
        "CICADA_CORE_ADDRESS",
        "https://canonical.example.com"
      )])
      .core_address()
      .unwrap(),
      "https://canonical.example.com"
    );
    // Alias alone.
    assert_eq!(
      env(&[("CICADA_ADDRESS", "https://alias.example.com")])
        .core_address()
        .unwrap(),
      "https://alias.example.com"
    );
    // Both: the canonical one wins, and nothing panics (envy used
    // to fail parsing the whole environment over the duplicate).
    assert_eq!(
      env(&[
        ("CICADA_CORE_ADDRESS", "https://canonical.example.com"),
        ("CICADA_ADDRESS", "https://alias.example.com"),
      ])
      .core_address()
      .unwrap(),
      "https://canonical.example.com"
    );
    // Neither: a clear error, naming both variables.
    let err = env(&[]).core_address().unwrap_err().to_string();
    assert!(err.contains("CICADA_CORE_ADDRESS"), "{err}");
    assert!(err.contains("CICADA_ADDRESS"), "{err}");
  }

  #[test]
  fn env_defaults_apply() {
    let env: Env = envy::from_iter([(
      "CICADA_CORE_ADDRESS".to_string(),
      "https://cicada.example.com".to_string(),
    )])
    .unwrap();
    assert!(env.cicada_environments.is_empty());
    assert_eq!(env.cicada_core_connect_timeout_secs, 5);
    assert_eq!(env.cicada_core_request_timeout_secs, 10);
    assert_eq!(env.cicada_private_key, default_private_key());

    let env: Env = envy::from_iter([
      (
        "CICADA_CORE_ADDRESS".to_string(),
        "https://cicada.example.com".to_string(),
      ),
      ("CICADA_ENVIRONMENTS".to_string(), "base, prod".to_string()),
    ])
    .unwrap();
    assert_eq!(env.cicada_environments, ["base", "prod"]);
  }
}
