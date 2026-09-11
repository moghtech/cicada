//! Key providers on the loading side: resolving a provider's
//! credential (inline under its bootstrap key, or files on the
//! Core host), building the per-kind KMS client, and probing the
//! connection.

use axum::http::StatusCode;
use cicada_client::entities::{
  encryption_key::{EncryptionKeyKind, EncryptionKeyRecord},
  key_provider::{KeyProviderId, KeyProviderKind, KeyProviderRecord},
};
use mogh_encryption::{EnvelopeEncryptedData, Key, Zeroizing, aead};
use mogh_error::{
  AddStatusCodeError,
  anyhow::{Context as _, anyhow},
};

use crate::{
  clients::{
    KeyCredential, barbican::Barbican, bitwarden::Bitwarden,
    okms::Okms, vault::Vault,
  },
  db::query,
  encryption::encryption_keys,
};

/// The local, self-loading kinds a provider credential may be
/// encrypted under. `Database` is excluded on purpose: a
/// credential wrapped by a key stored in the same database would
/// collapse the separation the inline storage exists for. Remote
/// kinds are excluded so the hierarchy stays two levels deep (a
/// provider whose bootstrap key lives on a provider would recurse).
pub fn ensure_bootstrap_kind(
  key: &EncryptionKeyRecord,
) -> mogh_error::Result<()> {
  if key.archived.is_some() {
    return Err(
      anyhow!(
        "Bootstrap key '{}' is archived. Restore it before use.",
        key.name
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  if !matches!(
    key.kind,
    EncryptionKeyKind::Disk | EncryptionKeyKind::Memory
  ) {
    return Err(
      anyhow!(
        "Bootstrap key '{}' has kind '{}'. Inline credentials \
        must be encrypted under a local 'Disk' or 'Memory' kind key.",
        key.name,
        key.kind
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Drop whatever a key provider's clients cache under its id (a
/// Bitwarden session and vault snapshot): call on
/// every provider-level write — connection / credential change,
/// archive, purge, restore — like
/// `secret_providers::invalidate_provider_mappings` does for
/// secret providers. Vault key-provider clients cache nothing.
pub fn invalidate_key_provider(id: &str) {
  crate::clients::bitwarden::forget_session(id);
}

/// The active key provider an External key is reached through.
pub async fn key_provider_for(
  key: &EncryptionKeyRecord,
) -> mogh_error::Result<KeyProviderRecord> {
  let provider_id = key.provider.as_ref().with_context(|| {
    format!(
      "{} encryption key '{}' has no key provider",
      key.kind, key.name
    )
  })?;
  active_key_provider(provider_id).await
}

/// An existing, active key provider (400 when archived): the one
/// rule for "usable provider", shared by the loading side and the
/// encryption key write handlers.
pub async fn active_key_provider(
  id: &KeyProviderId,
) -> mogh_error::Result<KeyProviderRecord> {
  let provider = query::key_provider::get_key_provider(&id.0).await?;
  if provider.archived.is_some() {
    return Err(
      anyhow!(
        "Key provider '{}' is archived. Restore it before use.",
        provider.name
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(provider)
}

/// Resolve a key provider's inline credential: fetch the envelope,
/// load the bootstrap key, decrypt and parse. None when the
/// provider uses credential files on the Core host.
///
/// Returns an explicitly boxed `Send` future to break the
/// `get_or_insert` -> `resolve_provider_credential` ->
/// `get_or_insert` future cycle (both its size and its auto-trait
/// computation). The hierarchy is two levels by construction:
/// bootstrap keys are local kinds, which never resolve a provider
/// credential themselves.
pub fn resolve_provider_credential<'a>(
  provider: &'a KeyProviderRecord,
) -> std::pin::Pin<
  Box<
    dyn Future<Output = mogh_error::Result<Option<KeyCredential>>>
      + Send
      + 'a,
  >,
> {
  Box::pin(async move {
    if !provider.credential_set {
      return Ok(None);
    }
    let bootstrap = provider.encryption_key.as_ref().context(
      "Key provider has an inline credential but no bootstrap key",
    )?;
    let data =
      query::key_provider::get_key_provider_credential(&provider.id)
        .await?
        .context(
          "Key provider inline credential missing from database",
        )?;
    let master = encryption_keys()
      .get_or_insert(&bootstrap.0)
      .await
      .map_err(|e| {
        e.error.context(
          "Failed to load the bootstrap key holding the KMS credential",
        )
      })?;
    let data = EnvelopeEncryptedData {
      key: mogh_encryption::EncryptedData {
        data: data.key,
        nonce: data.key_nonce,
      },
      data: mogh_encryption::EncryptedData {
        data: data.data,
        nonce: data.data_nonce,
      },
    };
    let bytes =
      aead::envelope_decrypt(&data, &master.key, &provider.id.0)
        .context("Failed to decrypt key provider credential")?;
    serde_json::from_slice(&bytes)
      .context("Invalid key provider credential payload")
      .map(Some)
      .map_err(Into::into)
  })
}

/// Verify the provider's connection: the endpoint and credential
/// authenticate against the KMS. Used at provider create and by
/// TestKeyProvider. `credential_override` carries the plaintext
/// credential of a candidate provider not yet stored (empty id);
/// None resolves the provider's stored credential source.
///
/// Vault and Barbican have permission-free auth probes, a
/// Bitwarden probe logs in and unlocks the vault (so the master
/// password is checked too). OVH KMS has none: listing service keys
/// needs an IAM grant a wrap-only credential lacks, so a candidate
/// OvhKms provider only gets its config checked (creating the
/// first key exercises the KMS), and a stored one is tested by
/// unwrapping one of its keys — the exact call key loading makes.
pub async fn probe_key_provider(
  provider: &KeyProviderRecord,
  credential_override: Option<KeyCredential>,
) -> mogh_error::Result<()> {
  let credential = match credential_override {
    Some(credential) => Some(credential),
    None => resolve_provider_credential(provider).await?,
  };
  match provider.kind {
    KeyProviderKind::OvhKms => {
      // Validates the config / credential source shape.
      Okms::from_provider(provider, None, credential.clone())?;
      if provider.id.0.is_empty() {
        return Ok(());
      }
      let key = query::encryption_key::list_all_encryption_keys(
        &[],
        crate::db::sql::Page::ALL,
        Default::default(),
        Some(&provider.id),
      )
      .await?
      .into_iter()
      .find(|key| key.key.is_some() && key.key_id.is_some())
      .context(
        "OvhKms providers are verified through their keys: create a key on the provider first (its creation exercises the KMS)",
      )?;
      let wrapped = key.key.as_deref().context("unreachable")?;
      let raw = Zeroizing::new(
        Okms::from_provider(
          provider,
          key.key_id.clone(),
          credential,
        )?
        .decrypt_datakey(wrapped)
        .await
        .with_context(|| {
          format!(
            "Failed to unwrap key '{}' through the provider",
            key.name
          )
        })?,
      );
      let raw = Key::from_slice(&raw)
        .context("OVH KMS returned invalid master key length")?;
      crate::encryption::verify_master_key(
        &key.verification,
        key.verification_encrypted,
        key.verification_nonce,
        &raw,
      )
      .with_context(|| {
        format!(
          "Key '{}' unwrapped but failed verification",
          key.name
        )
      })?;
    }
    KeyProviderKind::Barbican => {
      Barbican::from_key_provider(provider, credential)?
        .session()
        .await?
        .probe()
        .await?
    }
    KeyProviderKind::Vault => {
      Vault::from_key_provider(provider, "", credential)?
        .probe()
        .await?
    }
    KeyProviderKind::Bitwarden => {
      Bitwarden::from_key_provider(provider, credential)?
        .probe()
        .await?
    }
  }
  Ok(())
}
