//! Key providers on the loading side: resolving a provider's
//! credential (inline under its bootstrap key, or files on the
//! Core host), building the per-kind KMS client, and probing the
//! connection.

use axum::http::StatusCode;
use cicada_client::entities::{
  encryption_key::EncryptionKeyRecord,
  key_provider::{KeyProviderId, KeyProviderKind, KeyProviderRecord},
};
use mogh_encryption::{EnvelopeEncryptedData, Key, Zeroizing, aead};
use mogh_error::{
  AddStatusCodeError,
  anyhow::{Context as _, anyhow},
};

use crate::{
  clients::{
    KeyCredential, barbican::Barbican, okms::Okms, vault::Vault,
  },
  db::query,
  encryption::encryption_keys,
};

/// Vet a bootstrap key for the inline credentials of `providers`
/// (none on a provider create): it must be active, and its own
/// load chain must not pass through any of them. Any kind will do:
/// an External bootstrap key chains the provider behind another
/// provider, loaded lazily, and a loop would load through itself.
/// The posture trade-offs (a Database key leaves a database breach
/// enough, a Memory key needs initializing after every restart)
/// are the operator's call.
///
/// The loop check here is the 400 before any work; the
/// `ensure_acyclic_key_chain` trigger is the race-free guard.
pub async fn ensure_bootstrap_key(
  key: &EncryptionKeyRecord,
  providers: &[KeyProviderId],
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
  if let Some(provider) =
    query::key_provider::key_chain_reaches_provider(
      &key.id, providers,
    )
    .await?
  {
    return Err(
      anyhow!(
        "Bootstrap key '{}' loads through key provider '{}', so \
        it can't bootstrap that provider: the key would load \
        through itself",
        key.name,
        provider
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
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
/// computation). An External bootstrap key recurses through its
/// own provider the same way; the chain always ends, since no
/// write may close a loop (`ensure_acyclic_key_chain`).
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
/// OVH KMS has none: listing service keys
/// needs an IAM grant a wrap-only credential lacks, so a candidate
/// OvhKms provider only gets its config checked (creating the
/// first key exercises the KMS), and a stored one is tested by
/// unwrapping one of its keys — the exact call key loading makes.
pub async fn probe_key_provider(
  provider: &KeyProviderRecord,
  credential_override: Option<KeyCredential>,
) -> mogh_error::Result<()> {
  let overridden = credential_override.is_some();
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
    KeyProviderKind::Cicada => {
      // The remote is another Core, and the credential
      // authenticates there (GetCoreInfo, which also refuses this
      // Core's own endpoint). A candidate (a credential not stored
      // yet, or a provider not created yet) must neither be served
      // from nor populate the stored provider's tokens.
      let token =
        crate::clients::key_provider_token(provider, credential)?;
      let remote = if overridden || provider.id.0.is_empty() {
        crate::clients::cicada::RemoteCicada::candidate(
          &provider.endpoint,
          provider.credential_id.as_deref(),
          token,
        )?
      } else {
        crate::clients::cicada::RemoteCicada::for_provider(
          &provider.id.0,
          &provider.endpoint,
          provider.credential_id.as_deref(),
          token,
        )?
      };
      remote.probe().await?;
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
  }
  Ok(())
}
