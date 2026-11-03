//! Providers on the using side: the active provider a resource is
//! reached through, resolving a provider's credential source
//! (inline under its bootstrap key, files on the Core host, or the
//! workload identity token), building the per-kind client, and
//! probing the connection.

use axum::http::StatusCode;
use cicada_client::entities::{
  encryption_key::EncryptionKeyRecord,
  provider::{
    ProviderId, ProviderKind, ProviderRecord, ProviderResource,
  },
};
use mogh_encryption::Key;
use mogh_error::{
  AddStatusCodeError,
  anyhow::{Context as _, anyhow},
};
use secrecy::{ExposeSecret as _, SecretString};

use crate::{
  clients::{
    KeyCredential, ProviderCredential, barbican::Barbican,
    okms::Okms, provider_token, vault::Vault,
  },
  db::query::{self, credential::ProviderTable},
  encryption::provider_credential,
};

/// A resource may only be linked to a provider whose kind serves
/// its type (400 otherwise): keys live on a KMS, mappings resolve
/// through a secret store, filesystems sync from a git host or a
/// remote Core. `purpose` ends the refusal: "it cannot serve
/// {purpose}".
pub fn ensure_serves(
  provider: &ProviderRecord,
  resource: ProviderResource,
) -> mogh_error::Result<()> {
  if provider.kind.serves_resource(resource) {
    return Ok(());
  }
  Err(
    anyhow!(
      "Provider '{}' is a {} provider, which serves {}: it cannot \
      serve {}",
      provider.name,
      provider.kind,
      provider
        .kind
        .serves()
        .iter()
        .map(|r| r.noun())
        .collect::<Vec<_>>()
        .join(" and "),
      resource.noun()
    )
    .status_code(StatusCode::BAD_REQUEST),
  )
}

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
  providers: &[ProviderId],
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
    query::provider::key_chain_reaches_provider(&key.id, providers)
      .await?
  {
    return Err(
      anyhow!(
        "Bootstrap key '{}' loads through provider '{}', so it \
        can't bootstrap that provider: the key would load through \
        itself",
        key.name,
        provider
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// The active provider an External key is reached through.
pub async fn provider_for_key(
  key: &EncryptionKeyRecord,
) -> mogh_error::Result<ProviderRecord> {
  let provider_id = key.provider.as_ref().with_context(|| {
    format!(
      "{} encryption key '{}' has no provider",
      key.kind, key.name
    )
  })?;
  active_provider(provider_id).await
}

/// An existing, active provider (400 when archived): the one rule
/// for "usable provider", shared by the loading side and the write
/// handlers.
pub async fn active_provider(
  id: &ProviderId,
) -> mogh_error::Result<ProviderRecord> {
  let provider = query::provider::get_provider(&id.0).await?;
  if provider.archived.is_some() {
    return Err(
      anyhow!(
        "Provider '{}' is archived. Restore it before use.",
        provider.name
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(provider)
}

/// Resolve a provider's inline credential: decrypted under the
/// bootstrap key it rests under now ([provider_credential]: 409
/// while that key awaits initialization), then parsed (the parts
/// the kind uses: a token, an OvhKms certificate). None when the
/// provider stores none (credential files on the Core host, a
/// workload identity, or an anonymous git host).
///
/// Returns an explicitly boxed `Send` future to break the
/// `get_or_insert` -> `resolve_key_credential` ->
/// `get_or_insert` future cycle (both its size and its auto-trait
/// computation). An External bootstrap key recurses through its
/// own provider the same way; the chain always ends, since no
/// write may close a loop (`ensure_acyclic_key_chain`).
pub fn resolve_key_credential<'a>(
  provider: &'a ProviderRecord,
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
    let data =
      provider_credential(ProviderTable::Provider, &provider.id)
        .await
        .map_err(|e| {
          e.error
            .context("Failed to read the provider's credential")
            .status_code(e.status)
        })?
        .context(
          "Provider inline credential missing from database",
        )?;
    serde_json::from_str(&data)
      .map_err(crate::clients::json_error)
      .context("Invalid provider credential payload")
      .map(Some)
      .map_err(Into::into)
  })
}

/// The provider's credential source as the clients take it: the
/// stored inline credential's token (decrypted, see
/// [resolve_key_credential]), the workload identity token file
/// (`jwt_path`), the `token_path` file, or None for a provider
/// holding none (a git host serving public repositories).
pub async fn resolve_credential(
  provider: &ProviderRecord,
) -> mogh_error::Result<Option<ProviderCredential>> {
  if provider.credential_set {
    let credential = resolve_key_credential(provider).await?;
    let token = credential
      .and_then(|c| c.token)
      .context("Provider inline credential holds no token")?;
    return Ok(Some(ProviderCredential::Inline(SecretString::from(
      token.expose_secret().trim().to_string(),
    ))));
  }
  if let Some(jwt_path) = &provider.jwt_path {
    return Ok(Some(ProviderCredential::Jwt(jwt_path.clone())));
  }
  Ok(provider.token_path.clone().map(ProviderCredential::File))
}

/// [resolve_credential] for a use that needs one: every kind but a
/// git host holds one, so a missing credential is a broken row.
pub async fn require_credential(
  provider: &ProviderRecord,
) -> mogh_error::Result<ProviderCredential> {
  resolve_credential(provider)
    .await?
    .with_context(|| {
      format!(
        "Provider '{}' has no credential (neither an inline \
        credential nor 'token_path' nor 'jwt_path' is set)",
        provider.name
      )
    })
    .map_err(Into::into)
}

/// Verify the provider's connection: the endpoint and credential
/// authenticate against the remote. Used at provider create and by
/// TestProvider. Updates store connection changes unverified on
/// purpose, every kind's — a provider is repairable while its
/// remote is down — so TestProvider is the check to run after one.
/// `credential_override` carries the plaintext credential of a
/// candidate provider not yet stored (empty id), or of a stored
/// provider being re-entered; None resolves the provider's stored
/// credential source.
///
/// Vault, Barbican and a remote Core have permission-free auth
/// probes. An OVH KMS has none: listing service keys needs an IAM
/// grant a wrap-only credential lacks, so a candidate OvhKms
/// provider only gets its config checked (and a service account
/// login minted; creating the first key exercises the KMS), and a
/// stored one is tested by unwrapping one of its keys — the exact
/// call key loading makes. A git host names no repository to
/// reach: nothing to probe (TestRepository probes one).
pub async fn probe_provider(
  provider: &ProviderRecord,
  credential_override: Option<KeyCredential>,
) -> mogh_error::Result<()> {
  let overridden = credential_override.is_some();
  let credential = match credential_override {
    Some(credential) => Some(credential),
    None => resolve_key_credential(provider).await?,
  };
  match provider.kind {
    ProviderKind::Git => {}
    ProviderKind::OvhKms => {
      // Validates the config / credential source shape, and a
      // service account login mints its token.
      Okms::from_provider(provider, None, credential.clone())?
        .probe_login()
        .await?;
      if provider.id.0.is_empty() {
        return Ok(());
      }
      let key = query::encryption_key::list_all_encryption_keys(
        &[],
        crate::db::sql::Page::ALL,
        Default::default(),
        Some(&provider.id),
        None,
      )
      .await?
      .into_iter()
      .find(|key| key.key.is_some() && key.key_id.is_some())
      .context(
        "OvhKms providers are verified through their keys: create a key on the provider first (its creation exercises the KMS)",
      )?;
      let wrapped = key.key.as_deref().context("unreachable")?;
      let raw = Okms::from_provider(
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
      })?;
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
    ProviderKind::Cicada => {
      // The remote is another Core, and the credential
      // authenticates there (GetCoreInfo, which also refuses this
      // Core's own endpoint).
      crate::clients::cicada::RemoteCicada::for_probe(
        &provider.id.0,
        &provider.endpoint,
        provider.credential_id.as_deref(),
        provider_token(provider, credential)?,
        overridden,
      )?
      .probe()
      .await?;
    }
    ProviderKind::Barbican => {
      Barbican::from_provider(
        provider,
        provider_token(provider, credential)?,
      )?
      .session()
      .await?
      .probe()
      .await?
    }
    ProviderKind::Vault => {
      // A probe proves the credential: it is never answered from
      // (nor cached as) a login token, neither the stored
      // provider's (a Test must notice a revoked secret id or
      // workload token) nor another candidate's. Key loading and
      // mapping resolution keep sharing the provider's token.
      Vault::from_provider(
        provider,
        "",
        provider_token(provider, credential)?,
      )?
      .without_token_reuse()
      .probe()
      .await?
    }
  }
  Ok(())
}
