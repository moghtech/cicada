//! The external login providers behind [CicadaAuthImpl](super::CicadaAuthImpl).
//!
//! Two sources, merged by the auth server (static first):
//!
//! - **static**: the `oidc` / `github_oauth` / `google_oauth`
//!   sections of the Core config, under the reserved id of their
//!   kind, so the callback urls registered at the provider before
//!   stored providers existed keep working. Read only over the api.
//! - **stored**: the `login_providers` table, managed by super
//!   admins over the auth api. The auth server owns the shape of
//!   the configuration, so it is stored as json, except for the
//!   client secret: that is blanked out of the json and stored
//!   envelope encrypted under an encryption key (the provider's
//!   TypeID as associated data), like every other provider
//!   credential.
//!
//! The auth server asks for the stored providers on every
//! (unauthenticated) `GetLoginOptions`, so the decrypted list is
//! served from a short lived cache, dropped on every write.
//!
//! A provider whose client secret cannot be decrypted right now
//! is handed out disabled instead of failing anything, see
//! [unusable_provider].

use std::{sync::LazyLock, time::Duration};

use cicada_client::entities::{
  EncryptedData,
  encryption_key::EncryptionKeyId,
  external_login::ExternalLoginKind,
  log::LogTargetKind,
  login_provider::{LoginProviderId, LoginProviderRecord},
  typeid::ResourceId as _,
};
use mogh_auth_client::config::{
  ExternalLoginProvider, ExternalLoginProviderConfig,
  TokenExchangeConfig,
};
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use zeroize::Zeroize as _;

use crate::{
  api::{audit::AuditTarget, write::credential_encryption_key},
  auth::load_cache::LoadCache,
  config::core_config,
  db::{
    query::login_provider::{
      self as query, CreateLoginProviderQuery, StoredLoginProvider,
      UpdateLoginProviderQuery, UpdateSecret,
    },
    sql::{id_uuid, new_id},
  },
  encryption::{decrypt_string, encrypt_data},
};

/// How long the decrypted stored providers are served from memory.
/// Writes through this module drop the cache right away, so this
/// only bounds how long a change made elsewhere (directly on the
/// database) or a KMS becoming reachable again goes unnoticed.
const CACHE_TTL: Duration = Duration::from_secs(30);

/// The auth server's provider kind as Cicada's own (typeshared)
/// enum of the same variants.
pub fn login_kind(
  kind: mogh_auth_client::config::ExternalLoginKind,
) -> ExternalLoginKind {
  use mogh_auth_client::config::ExternalLoginKind as Kind;
  match kind {
    Kind::Oidc => ExternalLoginKind::Oidc,
    Kind::Github => ExternalLoginKind::Github,
    Kind::Google => ExternalLoginKind::Google,
  }
}

/// The enabled login providers of the Core config, under the
/// reserved id of their kind.
pub fn static_providers() -> Vec<ExternalLoginProvider> {
  static STATIC_PROVIDERS: LazyLock<Vec<ExternalLoginProvider>> =
    LazyLock::new(|| {
      let config = core_config();
      [
        (
          "OIDC",
          ExternalLoginProviderConfig::Oidc(config.oidc.clone()),
          config.oidc_token_exchange.clone(),
        ),
        (
          "Github",
          ExternalLoginProviderConfig::Github(
            config.github_oauth.clone(),
          ),
          // Github issues no signed tokens to exchange.
          TokenExchangeConfig::default(),
        ),
        (
          "Google",
          ExternalLoginProviderConfig::Google(
            config.google_oauth.clone(),
          ),
          config.google_oauth_token_exchange.clone(),
        ),
      ]
      .into_iter()
      .filter(|(_, config, _)| config.enabled())
      .map(|(name, config, token_exchange)| ExternalLoginProvider {
        id: config.kind().reserved_id().to_string(),
        name: name.to_string(),
        // Empty: the urls use the reserved id (`/auth/oidc/callback`).
        slug: String::new(),
        // The config has no per provider switch:
        // 'disable_user_registration' covers all of them.
        registration_disabled: false,
        token_exchange,
        config,
      })
      .collect()
    });
  STATIC_PROVIDERS.clone()
}

/// The decrypted stored providers. Holds client secrets, wiped
/// when the cache entry is replaced or dropped.
struct DecryptedProviders(Vec<ExternalLoginProvider>);

impl Drop for DecryptedProviders {
  fn drop(&mut self) {
    for provider in &mut self.0 {
      provider.config.zeroize();
    }
  }
}

/// A KMS becoming reachable again is the other change the ttl
/// bounds the notice of.
static CACHE: LoadCache<DecryptedProviders> =
  LoadCache::new(CACHE_TTL);

/// Drops the cached providers: after every write here, and when an
/// encryption key becomes usable (its providers were unusable
/// until then).
pub fn invalidate_cache() {
  CACHE.invalidate();
}

/// The stored providers with their client secrets decrypted.
///
/// A provider whose secret cannot be decrypted right now is listed
/// [unusable](unusable_provider) rather than not at all, and one
/// whose row no longer maps is logged and left out: neither may
/// take the other providers off the login page with it.
pub async fn list_providers()
-> mogh_error::Result<Vec<ExternalLoginProvider>> {
  CACHE
    .read_or_load(load_providers, |providers| providers.0.clone())
    .await
}

async fn load_providers() -> mogh_error::Result<DecryptedProviders> {
  let mut providers = Vec::new();
  for stored in query::list_stored_login_providers().await? {
    match stored {
      Ok(stored) => providers.push(load_provider(stored).await),
      Err(e) => warn!("Skipping login provider | {:#}", e.error),
    }
  }
  Ok(DecryptedProviders(providers))
}

/// The stored provider with the auth id, its client secret
/// decrypted (or [unusable](unusable_provider)).
pub async fn get_provider(
  provider_id: String,
) -> mogh_error::Result<Option<ExternalLoginProvider>> {
  // Through the cache, misses included: the login urls are
  // unauthenticated, and an unknown id must not cost a query (nor
  // an expired cache a decrypt) per request. Only the match is
  // cloned: every clone is another copy of a client secret.
  CACHE
    .read_or_load(load_providers, |providers| {
      providers
        .0
        .iter()
        .find(|provider| provider.id == provider_id)
        .cloned()
    })
    .await
}

/// The audit target of a login through the provider with the auth
/// id: a stored provider by its row's id (the name is looked up as
/// the record is written), one from the Core config by name, as it
/// has no row. A failed lookup is logged and the name recorded: a
/// login is never held up by its record.
pub async fn audit_target(
  provider_id: &str,
  provider_name: &str,
) -> Option<AuditTarget> {
  let by_name =
    || AuditTarget::name(LogTargetKind::LoginProvider, provider_name);
  if static_providers()
    .iter()
    .any(|provider| provider.id == provider_id)
  {
    return by_name();
  }
  match query::find_stored_login_provider(provider_id).await {
    Ok(Some(stored)) => {
      AuditTarget::id(LogTargetKind::LoginProvider, &stored.record.id)
    }
    Ok(None) => by_name(),
    Err(e) => {
      warn!(
        "Failed to look up login provider '{provider_id}' for the \
        record of a login | {:#}",
        e.error
      );
      by_name()
    }
  }
}

/// The auth server's provider for a stored row: the configuration
/// with the decrypted client secret put back in.
async fn load_provider(
  stored: StoredLoginProvider,
) -> ExternalLoginProvider {
  let StoredLoginProvider {
    record,
    mut config,
    token_exchange,
    secret,
  } = stored;
  match decrypt_secret(&record, secret).await {
    Ok(Some(secret)) => {
      *config.client_secret_mut() = secret.as_str().to_string();
    }
    Ok(None) => {}
    Err(e) => {
      warn!("Login provider is not usable | {:#}", e.error);
      unusable_provider(&mut config);
    }
  }
  ExternalLoginProvider {
    id: record.provider_id,
    name: record.name,
    slug: record.slug,
    registration_disabled: record.registration_disabled,
    token_exchange,
    config,
  }
}

/// How a provider is handed to the auth server while its client
/// secret cannot be decrypted (its encryption key awaits
/// initialization, its KMS is unreachable or lost): disabled and
/// without a secret. Disabled keeps it off the login page and
/// refuses its login urls (and the exchange of its tokens, though
/// that needs no secret), while super admins still see it in the
/// provider list and can delete it, or enter the client secret
/// again (see [update_provider]). Leaving it out instead would
/// make it unmanageable over the api, pinning its encryption key
/// for good.
fn unusable_provider(config: &mut ExternalLoginProviderConfig) {
  match config {
    ExternalLoginProviderConfig::Oidc(config) => {
      config.enabled = false
    }
    ExternalLoginProviderConfig::Github(config)
    | ExternalLoginProviderConfig::Google(config) => {
      config.enabled = false
    }
  }
}

/// The provider's decrypted client secret, None if it has none.
async fn decrypt_secret(
  record: &LoginProviderRecord,
  secret: Option<EncryptedData>,
) -> mogh_error::Result<Option<zeroize::Zeroizing<String>>> {
  let Some(secret) = secret else {
    return Ok(None);
  };
  let context =
    || format!("Login provider '{}' ({})", record.name, record.id.0);
  let encryption_key = record
    .encryption_key
    .as_ref()
    .context("Client secret is stored without an encryption key")
    .with_context(context)?;
  let secret =
    decrypt_string(&encryption_key.0, secret, &record.id.0)
      .await
      .map_err(|e| {
        e.error
          .context("Failed to decrypt the client secret")
          .context(context())
      })?
      .context(
        "The client secret's encryption key awaits initialization",
      )
      .with_context(context)?;
  Ok(Some(secret))
}

/// The configuration as stored: kind tagged json with the client
/// secret blanked, the secret taken out for the envelope.
fn split_secret(
  mut config: ExternalLoginProviderConfig,
) -> mogh_error::Result<(serde_json::Value, zeroize::Zeroizing<String>)>
{
  let secret = zeroize::Zeroizing::new(std::mem::take(
    config.client_secret_mut(),
  ));
  let config = serde_json::to_value(&config)
    .context("Failed to serialize login provider config")?;
  Ok((config, secret))
}

fn token_exchange_json(
  token_exchange: &TokenExchangeConfig,
) -> mogh_error::Result<serde_json::Value> {
  Ok(
    serde_json::to_value(token_exchange)
      .context("Failed to serialize token exchange config")?,
  )
}

/// Stores a provider created over the auth api, under the id the
/// auth server generated for it. Its client secret is encrypted
/// under the instance default encryption key;
/// `UpdateLoginProviderEncryptionKey` moves it to another.
pub async fn create_provider(
  provider: ExternalLoginProvider,
) -> mogh_error::Result<LoginProviderRecord> {
  let (config, secret) = split_secret(provider.config)?;
  // The id is generated up front so the secret can be encrypted
  // (with the id as associated data) and inserted atomically with
  // the provider row.
  let id = new_id();
  let secret = if secret.is_empty() {
    None
  } else {
    let encryption_key =
      credential_encryption_key(None, None).await?;
    let encrypted = encrypt_data(
      &encryption_key.0,
      secret.as_bytes(),
      &LoginProviderId::from_u128(id.as_u128()).0,
    )
    .await?;
    Some((id_uuid(&encryption_key)?, encrypted))
  };
  let created =
    query::create_login_provider(CreateLoginProviderQuery {
      id,
      provider_id: provider.id,
      name: provider.name,
      slug: provider.slug,
      registration_disabled: provider.registration_disabled,
      config,
      token_exchange: token_exchange_json(&provider.token_exchange)?,
      secret,
    })
    .await;
  invalidate_cache();
  created
}

/// Replaces a stored provider with the one the auth server merged
/// (it always carries the final client secret: a new one, or the
/// existing one carried over). The envelope is only rewritten when
/// the secret really changed, under the key it already rests
/// under, so saving a provider does not churn its envelope or
/// move it off a key it was deliberately put on.
///
/// While the stored secret cannot be decrypted the provider was
/// handed out [unusable](unusable_provider), and what comes back
/// may just echo that (disabled, no secret). Saving it would
/// disable the provider for good, so the update is refused unless
/// it enters the client secret again, which is the way out when
/// the key is lost: the fresh secret is stored under the current
/// key if that still encrypts, else under the default key.
pub async fn update_provider(
  provider: ExternalLoginProvider,
) -> mogh_error::Result<LoginProviderRecord> {
  let StoredLoginProvider {
    record,
    secret: envelope,
    ..
  } = query::find_stored_login_provider(&provider.id)
    .await?
    .context("No login provider found with given ID")
    .map_err(|e| {
      mogh_error::Error::from(e).status_code(StatusCode::NOT_FOUND)
    })?;
  let (config, secret) = split_secret(provider.config)?;

  let secret = match decrypt_secret(&record, envelope).await {
    Ok(existing)
      if existing.as_ref().map(|secret| secret.as_str())
        == Some(secret.as_str())
          .filter(|secret| !secret.is_empty()) =>
    {
      UpdateSecret::Keep
    }
    Ok(_) if secret.is_empty() => UpdateSecret::Clear,
    Ok(_) => {
      let encryption_key = credential_encryption_key(
        None,
        record.encryption_key.clone(),
      )
      .await?;
      let encrypted = encrypt_data(
        &encryption_key.0,
        secret.as_bytes(),
        &record.id.0,
      )
      .await?;
      UpdateSecret::Set(encryption_key, encrypted)
    }
    Err(e) if secret.is_empty() => {
      warn!("Refusing login provider update | {:#}", e.error);
      return Err(
        anyhow!(
          "The client secret of '{}' cannot be decrypted right now           (its encryption key is unavailable), so the provider shows           as disabled. Enter the client secret again to store it           under a usable key, or make its encryption key available",
          record.name
        )
        .status_code(StatusCode::CONFLICT),
      );
    }
    Err(_) => {
      let (encryption_key, encrypted) = encrypt_under_usable_key(
        record.encryption_key.clone(),
        secret.as_bytes(),
        &record.id.0,
      )
      .await?;
      UpdateSecret::Set(encryption_key, encrypted)
    }
  };

  let updated =
    query::update_login_provider(UpdateLoginProviderQuery {
      id: record.id,
      name: provider.name,
      slug: provider.slug,
      registration_disabled: provider.registration_disabled,
      config,
      token_exchange: token_exchange_json(&provider.token_exchange)?,
      secret,
    })
    .await;
  invalidate_cache();
  updated
}

/// Encrypts under `current`, falling back to the instance default
/// key when `current` cannot encrypt (the reason the secret is
/// being entered again).
async fn encrypt_under_usable_key(
  current: Option<EncryptionKeyId>,
  data: &[u8],
  associated_data: &String,
) -> mogh_error::Result<(EncryptionKeyId, EncryptedData)> {
  let default = credential_encryption_key(None, None).await?;
  let mut last_error = None;
  for encryption_key in current.into_iter().chain([default]) {
    match encrypt_data(&encryption_key.0, data, associated_data).await
    {
      Ok(encrypted) => return Ok((encryption_key, encrypted)),
      Err(e) => {
        warn!(
          "Cannot encrypt login provider client secret under key           '{}' | {:#}",
          encryption_key.0, e.error
        );
        last_error = Some(e);
      }
    }
  }
  // The chain always holds the default key.
  Err(last_error.expect("at least one encryption key was tried"))
}

/// Deletes a stored provider and every user's link to it.
pub async fn delete_provider(
  provider_id: String,
) -> mogh_error::Result<LoginProviderRecord> {
  let deleted = query::delete_login_provider(&provider_id).await;
  invalidate_cache();
  deleted
}

#[cfg(test)]
mod tests {
  use mogh_auth_client::config::{NamedOauthConfig, OidcConfig};

  use super::*;

  /// The stored json never carries the client secret, and keeps
  /// everything else (the kind tag included) so it parses back.
  #[test]
  fn split_secret_blanks_the_stored_config() {
    let config = ExternalLoginProviderConfig::Oidc(OidcConfig {
      enabled: true,
      provider: "https://idp.example.com".into(),
      client_id: "client-id".into(),
      client_secret: "super-secret".into(),
      admin_groups: vec!["admins".into()],
      ..Default::default()
    });
    let (stored, secret) = split_secret(config.clone()).unwrap();
    assert_eq!(secret.as_str(), "super-secret");
    assert!(!stored.to_string().contains("super-secret"));
    assert_eq!(stored["kind"], "Oidc");
    assert_eq!(stored["params"]["client_secret"], "");

    let mut parsed: ExternalLoginProviderConfig =
      serde_json::from_value(stored).unwrap();
    *parsed.client_secret_mut() = secret.as_str().to_string();
    assert_eq!(parsed, config);

    // Nothing to take from a provider without a secret.
    let (_, secret) = split_secret(
      ExternalLoginProviderConfig::Github(NamedOauthConfig {
        enabled: true,
        client_id: "client-id".into(),
        client_secret: String::new(),
      }),
    )
    .unwrap();
    assert!(secret.is_empty());
  }

  #[test]
  fn login_kind_maps_every_variant() {
    use mogh_auth_client::config::ExternalLoginKind as Kind;
    for (kind, expected) in [
      (Kind::Oidc, ExternalLoginKind::Oidc),
      (Kind::Github, ExternalLoginKind::Github),
      (Kind::Google, ExternalLoginKind::Google),
    ] {
      assert_eq!(login_kind(kind), expected);
      // The strings are what both the database CHECK and the
      // stored config's kind tag rely on.
      assert_eq!(kind.to_string(), expected.to_string());
    }
  }
}
