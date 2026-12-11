//! The Mogh supporter key (`mogh_supporter`), whose api is served
//! with [CicadaAuthImpl]. The key is long, so it is no config
//! setting: an admin sets it in the UI or with Terraform
//! (`SetSupporterKey`), and it is an app secret, kept in an
//! envelope under the app key (the `supporter_key` table, one row)
//! and moved with the other app secrets when the app key changes.
//!
//! The branding of an organization's key (`SetSupporterBranding`:
//! its icon, the icon's size, and whether it takes the place of the
//! CICADA home button) is kept next to it in the
//! `supporter_branding` table (one row of json). Nothing in it is
//! secret, every user's browser reads it, so it is not encrypted,
//! and it outlives the key: the UI shows it only for a key it
//! verified.

use mogh_auth_server::DynFuture;
use mogh_supporter::{
  SupporterBranding, Zeroizing, server::SupporterImpl,
};

use crate::{
  auth::CicadaAuthImpl,
  db::query::{
    supporter_branding,
    supporter_key::{self as query, ASSOCIATED_DATA},
  },
  encryption::{decrypt_string, seal_app_secret},
};

/// The root public keys of mogh.tech which sign Cicada's supporter
/// keys: Cicada's own, hardcoded. Core verifies the key in use
/// under them, and serves it to the UI only when it verifies (an
/// admin is told why it does not). The UI verifies what it is
/// served again, with the same keys hardcoded in
/// `ui/src/lib/supporter.ts`: change both together, a test below
/// compares them.
///
/// An entry is the Ed25519 public key as base64 SPKI DER, given by
/// Mogh. Its id is derived from it, and logged at startup: compare
/// it with the id Mogh published. Rotation adds an entry, and the
/// old one is removed a few releases later.
///
/// An entry can also contain the ML-DSA-65 public key of the root.
/// This key is after the Ed25519 key, with a `.` between the two
/// keys. Cicada then accepts only supporter keys that have a
/// signature from each of the two keys. If the ML-DSA-65 key is not
/// in the entry, a quantum computer can make a signature that Cicada
/// accepts.
const SUPPORTER_ROOT_KEYS: &[&str] = &[
  "MCowBQYDK2VwAyEASZ8iuxINsUCs1arjo/pDlkC9J0xj+Rb4ue4D+lPhnsk=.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",
];

impl SupporterImpl for CicadaAuthImpl {
  fn supporter_app(&self) -> &'static str {
    "cicada"
  }

  // No `supporter_config_key`: the key is set in the UI alone.

  fn supporter_root_keys(&self) -> &'static [&'static str] {
    // The test suite mints its keys under the test root of the
    // fixture (`fixture::mint`), which no build trusts.
    if cfg!(test) {
      return &[mogh_supporter::fixture::ROOT];
    }
    SUPPORTER_ROOT_KEYS
  }

  /// Decrypts the stored key with the app key it rests under. A key
  /// which can't be read at startup (the app key awaiting
  /// initialization, or its provider unreachable) is ignored until
  /// the next start, with a warning: Core does not stop for a badge.
  fn load_stored_supporter_key(
    &self,
  ) -> DynFuture<mogh_error::Result<Option<Zeroizing<String>>>> {
    Box::pin(async {
      let Some((encryption_key, data)) =
        query::get_supporter_key().await?
      else {
        return Ok(None);
      };
      match decrypt_string(&encryption_key.0, data, &ASSOCIATED_DATA)
        .await
      {
        // Handed over wrapped: the key is wiped wherever it is
        // dropped, with no plain copy made here.
        Ok(Some(key)) => Ok(Some(key)),
        Ok(None) => {
          warn!(
            "Ignoring the stored supporter key: its encryption key \
            '{}' awaits initialization. It is read again at the next \
            start",
            encryption_key.0
          );
          Ok(None)
        }
        Err(e) => {
          warn!(
            "Ignoring the stored supporter key, which could not be \
            decrypted | {:#}",
            e.error
          );
          Ok(None)
        }
      }
    })
  }

  fn store_supporter_key(
    &self,
    key: Option<Zeroizing<String>>,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      let Some(key) = key else {
        return query::delete_supporter_key().await;
      };
      let (encryption_key, data) =
        seal_app_secret(key.as_bytes(), &ASSOCIATED_DATA).await?;
      query::store_supporter_key(&encryption_key.id, data).await
    })
  }

  /// A stored branding which does not read is ignored with a
  /// warning: Core does not stop for how a badge looks.
  fn load_supporter_branding(
    &self,
  ) -> DynFuture<mogh_error::Result<Option<SupporterBranding>>> {
    Box::pin(async {
      let Some(branding) =
        supporter_branding::get_supporter_branding().await?
      else {
        return Ok(None);
      };
      match serde_json::from_value(branding) {
        Ok(branding) => Ok(Some(branding)),
        Err(e) => {
          warn!("Ignoring the stored supporter branding | {e}");
          Ok(None)
        }
      }
    })
  }

  fn store_supporter_branding(
    &self,
    branding: SupporterBranding,
  ) -> DynFuture<mogh_error::Result<()>> {
    Box::pin(async move {
      supporter_branding::store_supporter_branding(&branding).await
    })
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn the_root_keys_are_valid() {
    // Every entry is a key, listed once, and none is the public test
    // root of the fixture. A refused list fails with the reason (the
    // message of the error), not with the debug form of the error.
    mogh_supporter::check_root_keys(SUPPORTER_ROOT_KEYS)
      .unwrap_or_else(|e| panic!("{e}"));
  }

  /// The entries of `SUPPORTER_ROOT_KEYS` in the UI's source.
  fn ui_root_keys(ts: &str) -> Vec<String> {
    let declaration = ts
      .find("export const SUPPORTER_ROOT_KEYS")
      .expect("The UI declares no SUPPORTER_ROOT_KEYS");
    let rest = &ts[declaration..];
    let open =
      rest.find('[').expect("No `[` after SUPPORTER_ROOT_KEYS");
    let close =
      rest.find(']').expect("No `]` after SUPPORTER_ROOT_KEYS");
    rest[open + 1..close]
      .lines()
      .filter(|line| {
        let line = line.trim_start();
        !(line.starts_with("//")
          || line.starts_with("/*")
          || line.starts_with('*'))
      })
      .collect::<String>()
      .split(',')
      .map(|entry| entry.trim().trim_matches(['"', '\'', '`']))
      .filter(|entry| !entry.is_empty())
      .map(String::from)
      .collect()
  }

  /// The UI verifies what Core serves again: it has to trust the
  /// same root keys.
  #[test]
  fn the_ui_trusts_the_same_root_keys() {
    let path = concat!(
      env!("CARGO_MANIFEST_DIR"),
      "/../../ui/src/lib/supporter.ts"
    );
    let ts = std::fs::read_to_string(path)
      .unwrap_or_else(|e| panic!("Failed to read {path} | {e}"));
    assert_eq!(
      ui_root_keys(&ts),
      SUPPORTER_ROOT_KEYS,
      "ui/src/lib/supporter.ts and Core list different root keys"
    );
  }

  #[test]
  fn the_ui_root_keys_are_read_as_written() {
    let ts = r#"
/** The public keys, `"<public key>"`. */
export const SUPPORTER_ROOT_KEYS: RootKeys = Object.freeze([
  // Since 2026.
  "MCowBQYDK2VwAyEAaa//bb+cc=",
  "MCowBQYDK2VwAyEAdd==",
]);
"#;
    assert_eq!(
      ui_root_keys(ts),
      ["MCowBQYDK2VwAyEAaa//bb+cc=", "MCowBQYDK2VwAyEAdd=="]
    );
    assert!(
      ui_root_keys(
        "export const SUPPORTER_ROOT_KEYS: RootKeys = Object.freeze([]);"
      )
      .is_empty()
    );
  }
}
