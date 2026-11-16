//! Workload identity behind [CicadaAuthImpl](super::CicadaAuthImpl):
//! machines (CI jobs, Kubernetes service accounts, ...) exchange
//! the token their platform issues them for a short lived Cicada
//! token at `POST /auth/token` (RFC 8693), instead of holding an
//! api key. The auth server verifies the token against a trusted
//! issuer and matches it to one of the issuer's rules; Cicada
//! stores the issuers, and keeps one user per rule.
//!
//! The issuers live in the `trusted_issuers` table, managed by
//! admins over the auth api (unlike the login providers, none
//! come from the Core config). The one secret an issuer can hold
//! is the reviewer credential of a TokenReview source (the bearer
//! token Core presents to the cluster's TokenReview API): like a
//! login provider's client secret it is blanked out of the stored
//! config and kept envelope encrypted under the app key
//! ([seal_trusted_issuer_secret]; never a fallback key, so a new
//! credential is refused until an admin chooses one). Everything
//! else about an issuer is stored as it arrives.
//!
//! The user of a rule ([get_or_create_workload_user]) is an
//! ordinary user to the rest of Cicada: its groups grant it access
//! (their policies, and implied access), the audit trail names it. What sets it apart is that
//! the rule alone defines it, see
//! [UserWorkload](cicada_client::entities::user::UserWorkload).

use std::{sync::Mutex, time::Duration};

use cicada_client::entities::{
  device::DeviceId,
  log::{LogOperation, LogTargetKind},
  trusted_issuer::TrustedIssuerId,
  typeid::ResourceId as _,
};
use mogh_auth_client::config::{TrustedIssuer, TrustedIssuerKeys};
use mogh_auth_server::provider::workload::{
  LiveIssuer, WorkloadAccess, WorkloadIdentity,
  sync_all_workload_users,
};
use mogh_cache::LoadCache;
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use zeroize::Zeroize as _;

use crate::{
  audit::AuditTarget,
  auth::audit,
  clients::ensure_url_no_userinfo,
  db::{
    query::{
      login_provider::UpdateSecret,
      trusted_issuer::{self as query, StoredTrustedIssuer},
      user::{
        WorkloadSync, WorkloadUser, WorkloadUserChange,
        get_or_create_workload_user as get_or_create,
        prune_workload_users,
      },
    },
    records::UserRecord,
    sql::{id_uuid, new_id},
  },
  encryption::{decrypt_string, seal_trusted_issuer_secret},
};

/// The auth server asks for the stored issuers on every
/// (unauthenticated) token exchange.
static CACHE: LoadCache<DecryptedIssuers> =
  LoadCache::new(Duration::from_secs(30));

/// The issuers with their reviewer credentials decrypted, zeroized
/// as the cache drops them.
struct DecryptedIssuers(Vec<TrustedIssuer>);

impl Drop for DecryptedIssuers {
  fn drop(&mut self) {
    for issuer in &mut self.0 {
      if let Some(token) = issuer.keys.review_token_mut() {
        token.zeroize();
      }
    }
  }
}

/// The TokenReview issuers reviewing through a device, as (the
/// device's decoded id, the issuer's id), from the issuers as
/// [load_issuers] last loaded them: what [reviewer_connected] reads
/// on every device connection, with no query. A review of an issuer
/// first lists the issuers, so an issuer whose review failed is in
/// here from that listing on.
static REVIEWERS: Mutex<Vec<(u128, String)>> = Mutex::new(Vec::new());

/// A device connected as a periphery: the issuers reviewing through
/// it start afresh. A review through a device that is not connected
/// (a periphery restarting, say) fails with 503, and the auth
/// server then leaves the issuer alone for 30 seconds
/// (`gated_review`): without this, the issuer's exchanges would stay
/// 503 for up to 30 seconds after the reviewer is back. Evicting
/// also drops the issuer's cached keys and review client, which the
/// next exchange loads again. The ids compare decoded, as a device
/// id decodes in any letter case.
pub fn reviewer_connected(device: &DeviceId) {
  let Ok(device) = device.to_u128() else {
    return;
  };
  let issuers = REVIEWERS
    .lock()
    .unwrap_or_else(|e| e.into_inner())
    .iter()
    .filter(|(reviewer, _)| *reviewer == device)
    .map(|(_, issuer)| issuer.clone())
    .collect::<Vec<_>>();
  for issuer in issuers {
    mogh_auth_server::provider::workload::evict_verification_keys(
      &issuer,
    );
  }
}

/// The (device, issuer) pairs of [REVIEWERS] for `issuers`.
fn reviewers(issuers: &[TrustedIssuer]) -> Vec<(u128, String)> {
  issuers
    .iter()
    .filter_map(|issuer| match &issuer.keys {
      TrustedIssuerKeys::TokenReview(config)
        if !config.device.is_empty() =>
      {
        let device =
          DeviceId(config.device.clone()).to_u128().ok()?;
        Some((device, issuer.id.clone()))
      }
      _ => None,
    })
    .collect()
}

/// Drops the cached issuers: called by the issuer writes here, and
/// by the encryption key writes which change what the stored
/// reviewer credentials decrypt under (choosing an app key,
/// initializing or rotating one).
pub fn invalidate_cache() {
  CACHE.invalidate();
}

/// The stored issuers with their reviewer credentials decrypted.
///
/// An issuer whose credential cannot be decrypted right now is
/// listed disabled rather than not at all (its exchanges refuse,
/// while admins still see it and can re-enter the credential or
/// delete it), and one whose row no longer maps is logged and left
/// out: neither may take the other issuers' workloads down with it.
pub async fn list_issuers() -> mogh_error::Result<Vec<TrustedIssuer>>
{
  CACHE
    .read_or_load(load_issuers, |issuers| issuers.0.clone())
    .await
}

async fn load_issuers() -> mogh_error::Result<DecryptedIssuers> {
  let mut issuers = Vec::new();
  for stored in query::list_stored_trusted_issuers().await? {
    match stored {
      Ok(stored) => issuers.push(load_issuer(stored).await),
      Err(e) => warn!("Skipping trusted issuer | {:#}", e.error),
    }
  }
  *REVIEWERS.lock().unwrap_or_else(|e| e.into_inner()) =
    reviewers(&issuers);
  Ok(DecryptedIssuers(issuers))
}

/// The auth server's issuer for a stored row: the configuration
/// with the decrypted reviewer credential put back in.
async fn load_issuer(stored: StoredTrustedIssuer) -> TrustedIssuer {
  let StoredTrustedIssuer {
    id,
    mut issuer,
    encryption_key,
    secret,
  } = stored;
  match decrypt_review_token(
    &id.0,
    &issuer.name,
    encryption_key,
    secret,
  )
  .await
  {
    Ok(Some(token)) => match issuer.keys.review_token_mut() {
      Some(slot) => *slot = token.as_str().to_string(),
      // An envelope beside another keys source: a row written
      // behind the api. The issuer works without it.
      None => warn!(
        "Trusted issuer '{}' stores a reviewer credential its \
        keys source does not use",
        issuer.name
      ),
    },
    Ok(None) => {}
    Err(e) => {
      warn!("Trusted issuer is not usable | {:#}", e.error);
      issuer.enabled = false;
    }
  }
  issuer
}

/// The issuer's decrypted reviewer credential, None if it has none.
async fn decrypt_review_token(
  row_id: &str,
  name: &str,
  encryption_key: Option<
    cicada_client::entities::encryption_key::EncryptionKeyId,
  >,
  secret: Option<cicada_client::entities::EncryptedData>,
) -> mogh_error::Result<Option<zeroize::Zeroizing<String>>> {
  let Some(secret) = secret else {
    return Ok(None);
  };
  let context = || format!("Trusted issuer '{name}' ({row_id})");
  let encryption_key = encryption_key
    .context(
      "Reviewer credential is stored without an encryption key",
    )
    .with_context(context)?;
  let secret = decrypt_string(&encryption_key.0, secret, &row_id)
    .await
    .map_err(|e| {
      e.error
        .context("Failed to decrypt the reviewer credential")
        .context(context())
    })?
    .context(
      "The reviewer credential's encryption key awaits initialization",
    )
    .with_context(context)?;
  Ok(Some(secret))
}

/// The trusted issuer rule an onboarding key is bound to, among the
/// issuers in force (as the auth server lists them): the issuer's
/// id, as given or taken from the rule. Refuses (400, naming what
/// is missing) a rule the given issuer does not have, a rule no
/// issuer has, and, with no issuer given, a rule id several issuers
/// have (the generated ids never collide; it names them, so the
/// caller gives `issuer_id`). A disabled issuer or rule counts: the
/// binding stands, the rule simply takes no token meanwhile.
pub async fn resolve_rule(
  issuer_id: Option<&str>,
  rule_id: &str,
) -> mogh_error::Result<String> {
  let issuers =
    mogh_auth_server::provider::workload::list_trusted_issuers(
      &super::CicadaAuthImpl,
    )
    .await?;
  let bad_request = |message: String| {
    anyhow!(message).status_code(StatusCode::BAD_REQUEST)
  };
  if let Some(issuer_id) = issuer_id {
    let issuer = issuers
      .iter()
      .find(|resolved| resolved.issuer.id == issuer_id)
      .ok_or_else(|| {
        bad_request(format!(
          "No trusted issuer has the id {issuer_id:?}"
        ))
      })?;
    if !issuer.issuer.rules.iter().any(|rule| rule.id == rule_id) {
      return Err(bad_request(format!(
        "The trusted issuer {issuer_id:?} has no rule with the id {rule_id:?}"
      )));
    }
    return Ok(issuer_id.to_string());
  }
  let having = issuers
    .iter()
    .filter(|resolved| {
      resolved.issuer.rules.iter().any(|rule| rule.id == rule_id)
    })
    .map(|resolved| resolved.issuer.id.as_str())
    .collect::<Vec<_>>();
  match having.as_slice() {
    [] => Err(bad_request(format!(
      "No trusted issuer has a rule with the id {rule_id:?}"
    ))),
    [issuer_id] => Ok(issuer_id.to_string()),
    several => Err(bad_request(format!(
      "The rule id {rule_id:?} is on several trusted issuers ({}): give issuer_id",
      several.join(", ")
    ))),
  }
}

/// Reviews a workload token through the periphery of a TokenReview
/// issuer's `device`: the periphery posts the TokenReview inside
/// the cluster with its own service account, so Core stores no
/// cluster credential and needs no reach to the api server
/// ([CoreRequest::ReviewKubernetesToken]). The cluster's refusal of
/// the token is a 400 naming its error; everything else (device
/// offline, an application loader, a periphery too old to serve
/// reviews, a timeout, the cluster unreachable from the pod) leaves
/// the issuer unavailable (503, the detail logged), like a cluster
/// Core cannot reach on a direct issuer.
///
/// [CoreRequest::ReviewKubernetesToken]: cicada_client::api::ws::CoreRequest::ReviewKubernetesToken
pub async fn review_through_device(
  issuer: &TrustedIssuer,
  device: &str,
  token: &str,
) -> mogh_error::Result<
  mogh_auth_server::provider::workload::ReviewedToken,
> {
  use cicada_client::api::ws::{
    CoreRequest, ReviewKubernetesToken, ReviewedKubernetesToken,
  };
  // The registry holds a connection under its device's id as the
  // row spells it, while an id decodes in any letter case: an
  // issuer of the Core config names the device as written there.
  let device = DeviceId(device.to_string())
    .to_u128()
    .map(|id| DeviceId::from_u128(id).0)
    .unwrap_or_else(|_| device.to_string());
  let device = device.as_str();
  let unavailable = |context: String| {
    warn!(
      issuer_id = issuer.id,
      issuer = issuer.name,
      device,
      "Token review through the device failed | {context}"
    );
    anyhow!("Trusted issuer '{}' is not available", issuer.name)
      .status_code(StatusCode::SERVICE_UNAVAILABLE)
  };
  let Some(conn) = crate::ws::registry::get(device) else {
    return Err(unavailable(String::from(
      "The device is not connected",
    )));
  };
  if conn.agent.is_some() {
    return Err(unavailable(String::from(
      "The device is an application loader, not a periphery",
    )));
  }
  let (status, body) = conn
    .request(&CoreRequest::ReviewKubernetesToken(
      ReviewKubernetesToken {
        token: token.to_string(),
        audiences: issuer.audiences.clone(),
      },
    ))
    .await
    .map_err(|e| unavailable(format!("{:#}", e.error)))?;
  if status == 404 {
    return Err(unavailable(format!(
      "The periphery ({}) does not serve token reviews: upgrade it",
      conn.periphery_version
    )));
  }
  if !(200..300).contains(&status) {
    // Escaped: the body is the periphery's (or, passed through, the
    // cluster's) to choose, and a line break in a log line would
    // forge log lines (see the middleware's name escaping).
    let body = body
      .get()
      .chars()
      .take(300)
      .collect::<String>()
      .escape_debug()
      .to_string();
    return Err(unavailable(format!(
      "The periphery answered {status}: {body}"
    )));
  }
  let reviewed: ReviewedKubernetesToken =
    serde_json::from_str(body.get()).map_err(|e| {
      unavailable(format!("The review answer does not parse: {e}"))
    })?;
  if !reviewed.authenticated {
    // Escaped like the raw body above.
    let detail = Some(reviewed.error.trim())
      .filter(|error| !error.is_empty())
      .map(|error| {
        format!(
          ": {}",
          error.chars().take(300).collect::<String>().escape_debug()
        )
      })
      .unwrap_or_default();
    return Err(
      anyhow!("The cluster did not authenticate the token{detail}")
        .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(mogh_auth_server::provider::workload::ReviewedToken::new(
    reviewed.username,
    reviewed.audiences,
  ))
}

/// The audit target of a workload's login through the issuer with
/// the auth id: the issuer by its row's id, or by name when no row
/// has the id any more (deleted since the token was verified), like
/// [login_provider::audit_target](super::login_provider::audit_target).
pub async fn audit_target(
  issuer_id: &str,
  issuer_name: &str,
) -> Option<AuditTarget> {
  let by_name =
    || AuditTarget::name(LogTargetKind::TrustedIssuer, issuer_name);
  match query::find_trusted_issuer_id(issuer_id).await {
    Ok(Some(id)) => {
      AuditTarget::id(LogTargetKind::TrustedIssuer, &id)
    }
    Ok(None) => by_name(),
    Err(e) => {
      warn!(
        "Failed to look up trusted issuer '{issuer_id}' for the \
        record of a login | {:#}",
        e.error
      );
      by_name()
    }
  }
}

/// Refuses (400) an issuer whose urls carry credentials: the
/// `issuer` (discovery is fetched below it) and a `JwksUri` key
/// set. The auth server refuses them before calling in here; this
/// is the backstop, so Cicada never stores one either way. A
/// `Static` key set is json, not a url.
pub fn ensure_issuer_urls(
  issuer: &TrustedIssuer,
) -> mogh_error::Result<()> {
  ensure_url_no_userinfo("issuer", &issuer.issuer)?;
  if let TrustedIssuerKeys::JwksUri(url) = &issuer.keys {
    ensure_url_no_userinfo("keys", url)?;
  }
  if let TrustedIssuerKeys::TokenReview(config) = &issuer.keys
    && !config.url.is_empty()
  {
    ensure_url_no_userinfo("token review url", &config.url)?;
  }
  Ok(())
}

/// Refuses (400) a TokenReview issuer naming a `device` no device
/// row has: the reviews would only ever fail. The device may still
/// go away later, which fails its issuer's logins (503) until it
/// returns or the issuer is changed, like an unreachable cluster.
///
/// The issuer is stored naming the device by the id of the row the
/// lookup found: an id decodes in any letter case, and the stored
/// config should read as the device's id does everywhere else.
async fn ensure_review_device(
  issuer: &mut TrustedIssuer,
) -> mogh_error::Result<()> {
  let TrustedIssuerKeys::TokenReview(config) = &mut issuer.keys
  else {
    return Ok(());
  };
  if config.device.is_empty() {
    return Ok(());
  }
  let device = crate::db::query::device::get_device(&config.device)
    .await
    .map_err(|e| {
      anyhow!(
        "The TokenReview source names no known device: {:#}",
        e.error
      )
      .status_code(StatusCode::BAD_REQUEST)
    })?;
  config.device = device.id.0;
  Ok(())
}

/// Whether the device is a review device: a stored TokenReview
/// issuer (enabled or not) reviews its tokens through it. An id
/// that does not decode is no device's, so none.
pub async fn is_review_device(
  device: &str,
) -> mogh_error::Result<bool> {
  let Ok(device) = DeviceId(device.to_string()).to_u128() else {
    return Ok(false);
  };
  Ok(query::review_devices(None).await?.contains(&device))
}

/// The refusal (403) of a non-admin's write changing who can
/// connect as a review device ([ensure_review_device_admin]),
/// saying why: `change` is what was refused ("set its public
/// keys"). The issuer is not named: the issuers are an admin's to
/// list.
pub fn review_device_refusal(change: &str) -> mogh_error::Error {
  anyhow!(
    "The device reviews the workload tokens of a trusted issuer, \
    and whoever connects as it vouches for every rule of that \
    issuer: only an admin may {change}"
  )
  .status_code(StatusCode::FORBIDDEN)
}

/// Refuses (403, [review_device_refusal]) a non-admin's write
/// changing who can connect as a review device: new public keys
/// (UpdateDevice), a recovery key, its deletion, and a change of
/// its `delete_after_disconnect_secs` (a delete by proxy: Core
/// deletes it once it is gone that long).
///
/// A review device answers the reviews of every token of its
/// issuer, and its `authenticated: true` is the only check of the
/// token's signature: the auth server then matches the token's
/// claims against every rule of the issuer. Whoever connects as the
/// device mints the workload identity of any rule, whose groups the
/// subset rule over the device's own groups never sees. Only an
/// admin points an issuer at a device (the auth server's issuer
/// writes are admin only), so only an admin changes its keys. The
/// device's own key rotation (AddDevicePublicKey,
/// RetireOtherDevicePublicKeys) stays its own: the caller already
/// connects as it. A recovery key recovers it only when minted
/// since it became one ([ensure_recovery_minted_since]).
pub async fn ensure_review_device_admin(
  client: &crate::auth::middleware::Client,
  device: &str,
  change: &str,
) -> mogh_error::Result<()> {
  if client.is_admin_user() || !is_review_device(device).await? {
    return Ok(());
  }
  Err(review_device_refusal(change))
}

/// Refuses (403) RecoverDevice on a review device with a recovery
/// key minted before every issuer reviewing through the device was
/// last stored. A recovery key minted since was minted while the
/// device was a review device, which only an admin may
/// ([ensure_review_device_admin]); an older one may be a non-admin's
/// from before, which would hand them the device (and every rule of
/// its issuer) the same way. Conservative: an issuer changed in any
/// way since the key was minted (its rules, say) retires the key
/// for this device too, and an admin mints a new one.
pub async fn ensure_recovery_minted_since(
  device: &DeviceId,
  minted_at: chrono::DateTime<chrono::Utc>,
) -> mogh_error::Result<()> {
  let Ok(device) = device.to_u128() else {
    return Ok(());
  };
  if !query::review_devices(Some(minted_at))
    .await?
    .contains(&device)
  {
    return Ok(());
  }
  Err(
    anyhow!(
      "The device reviews the workload tokens of a trusted issuer, \
      and whoever connects as it vouches for every rule of that \
      issuer: only a recovery key minted since the issuer was last \
      stored recovers it, and only an admin mints one"
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

/// Refuses (400) an issuer with a rule setting `admin`: a rule
/// grants its workloads the access of its groups, through the
/// policies naming them, and never makes an admin. The auth
/// server's rules carry the flag for the apps that use it.
pub fn ensure_no_admin_rules(
  issuer: &TrustedIssuer,
) -> mogh_error::Result<()> {
  if let Some(rule) = issuer.rules.iter().find(|rule| rule.admin) {
    return Err(
      anyhow!(
        "The rule '{}' sets 'admin': a trusted issuer rule makes no \
        admin. Give the rule groups, and grant them access with a \
        policy",
        rule.name
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Refuses (400) an issuer with a rule naming a group no principal
/// may be named: the rule's groups become its workload users'
/// ([principal_groups](crate::names::principal_groups)).
pub fn ensure_rule_groups(
  issuer: &TrustedIssuer,
) -> mogh_error::Result<()> {
  for rule in &issuer.rules {
    if let Err(e) =
      crate::names::principal_groups("groups", rule.groups.clone())
    {
      return Err(
        anyhow!("The rule '{}': {:#}", rule.name, e.error)
          .status_code(e.status),
      );
    }
  }
  Ok(())
}

/// Stores an issuer created over the auth api. The reviewer
/// credential of a TokenReview source, if any, is sealed under the
/// app key ([seal_trusted_issuer_secret]: 409 while none is
/// chosen); an issuer without one holds no envelope and no key.
///
/// The auth server refused (409) an issuer which would leave an
/// enabled TokenReview issuer sharing its issuer url with any other
/// enabled issuer before calling in here: the exchange tries every
/// enabled issuer of a token's `iss`, and trying a TokenReview
/// candidate posts the whole bearer token to its cluster (or
/// reviewer device). One stored past that rule is never reviewed:
/// the exchange answers 503 for it.
pub async fn create_issuer(
  mut issuer: TrustedIssuer,
) -> mogh_error::Result<TrustedIssuerId> {
  ensure_issuer_urls(&issuer)?;
  ensure_no_admin_rules(&issuer)?;
  ensure_rule_groups(&issuer)?;
  ensure_review_device(&mut issuer).await?;
  let (issuer, secret) = split_review_token(issuer);
  // The row id is generated up front so the credential can be
  // encrypted (with the id as associated data) and inserted
  // atomically with the issuer row.
  let id = new_id();
  let secret = if secret.is_empty() {
    None
  } else {
    let (encryption_key, encrypted) = seal_trusted_issuer_secret(
      secret.as_bytes(),
      &TrustedIssuerId::from_u128(id.as_u128()).0,
    )
    .await?;
    Some((id_uuid(&encryption_key.id)?, encrypted))
  };
  let created =
    query::create_trusted_issuer(id, &issuer, secret).await;
  CACHE.invalidate();
  created
}

/// The issuer as stored: the config with the reviewer credential
/// blanked, the credential taken out for the envelope. Issuers
/// whose keys source holds no credential come back unchanged, with
/// an empty credential.
fn split_review_token(
  mut issuer: TrustedIssuer,
) -> (TrustedIssuer, zeroize::Zeroizing<String>) {
  let secret = zeroize::Zeroizing::new(
    issuer
      .keys
      .review_token_mut()
      .map(std::mem::take)
      .unwrap_or_default(),
  );
  (issuer, secret)
}

/// Replaces the stored issuer (the auth server checked the one
/// TokenReview issuer per url rule first, see [create_issuer]). The
/// write takes the users of its rules along, in its transaction: deleted with a removed rule,
/// disabled with a disabled one, see
/// [update_trusted_issuer](query::update_trusted_issuer). Each user
/// it disabled, enabled again or deleted is a record of the save
/// ([record_workload_sync]). The auth server then calls
/// [sync_workload_users] (under the same in-process issuer lock),
/// which finds them in line already.
/// The auth server merges before it calls in here, so `issuer`
/// always carries the final reviewer credential: a new one, or the
/// existing one carried over. The envelope is only rewritten when
/// the credential really changed, then sealed under the app key;
/// an unchanged credential keeps its envelope (no churn, even
/// while it rests under another key: moving the app secrets onto
/// the app key is the app flag's job). While the stored credential
/// cannot be decrypted the issuer was handed out disabled, and an
/// update not entering the credential again is refused (409), the
/// way out when the key is lost.
pub async fn update_issuer(
  mut issuer: TrustedIssuer,
) -> mogh_error::Result<TrustedIssuerId> {
  ensure_issuer_urls(&issuer)?;
  ensure_no_admin_rules(&issuer)?;
  ensure_rule_groups(&issuer)?;
  ensure_review_device(&mut issuer).await?;
  let stored = query::find_stored_trusted_issuer(&issuer.id)
    .await?
    .context("No trusted issuer found with given ID")
    .map_err(|e| {
      mogh_error::Error::from(e).status_code(StatusCode::NOT_FOUND)
    })?;
  let (issuer, secret) = split_review_token(issuer);

  let secret = match decrypt_review_token(
    &stored.id.0,
    &issuer.name,
    stored.encryption_key,
    stored.secret,
  )
  .await
  {
    Ok(existing)
      if existing.as_ref().map(|secret| secret.as_str())
        == Some(secret.as_str())
          .filter(|secret| !secret.is_empty()) =>
    {
      UpdateSecret::Keep
    }
    Ok(_) if secret.is_empty() => UpdateSecret::Clear,
    Ok(_) => seal_secret(secret.as_bytes(), &stored.id.0).await?,
    Err(e) if secret.is_empty() => {
      // Only a config which keeps reviewing with a stored
      // credential (a TokenReview `url`) is refused: an update
      // moving to a source without one abandons the undecryptable
      // credential deliberately, and clears it.
      let keeps_credential = matches!(
        &issuer.keys,
        TrustedIssuerKeys::TokenReview(config)
          if !config.url.is_empty()
      );
      if !keeps_credential {
        warn!(
          "Clearing the undecryptable reviewer credential of '{}': \
           the update moves it to a source without one | {:#}",
          issuer.name, e.error
        );
        UpdateSecret::Clear
      } else {
        warn!("Refusing trusted issuer update | {:#}", e.error);
        return Err(
          anyhow!(
            "The reviewer credential of '{}' cannot be decrypted \
            right now (its encryption key is unavailable), so the \
            issuer shows as disabled. Enter the credential again to \
            store it under the app key, or make its encryption key \
            available",
            issuer.name
          )
          .status_code(StatusCode::CONFLICT),
        );
      }
    }
    Err(_) => seal_secret(secret.as_bytes(), &stored.id.0).await?,
  };

  let updated = query::update_trusted_issuer(&issuer, secret).await;
  CACHE.invalidate();
  let (id, sync) = updated?;
  record_workload_sync(&sync);
  log_workload_sync(
    &format!("'{}' ({})", issuer.name, issuer.id),
    &sync,
  );
  Ok(id)
}

/// A changed reviewer credential, sealed under the app key.
async fn seal_secret(
  secret: &[u8],
  associated_data: &String,
) -> mogh_error::Result<UpdateSecret> {
  let (encryption_key, encrypted) =
    seal_trusted_issuer_secret(secret, associated_data).await?;
  Ok(UpdateSecret::Set(encryption_key.id, encrypted))
}

/// Deletes the stored issuer and the users of its rules, each a
/// record of the delete. Returns the deleted row's id and name (for
/// its record).
pub async fn delete_issuer(
  issuer_id: String,
) -> mogh_error::Result<(TrustedIssuerId, String)> {
  let deleted = query::delete_trusted_issuer(&issuer_id).await;
  CACHE.invalidate();
  let (id, name, deleted) = deleted?;
  if !deleted.is_empty() {
    info!(
      "Deleted {} user(s) of trusted issuer '{issuer_id}'",
      deleted.len()
    );
  }
  audit::record_targets(LogOperation::Delete, user_targets(&deleted));
  Ok((id, name))
}

/// The users as records' targets, named as they were (a deleted
/// one is gone by the time its record is written).
fn user_targets(users: &[WorkloadUserChange]) -> Vec<AuditTarget> {
  users
    .iter()
    .filter_map(|user| {
      AuditTarget::id(LogTargetKind::User, &user.id)
        .map(|target| target.named(&user.username))
    })
    .collect()
}

/// One record per workload user a sync disabled or enabled again
/// (`Update`) or deleted (`Delete`), for the request (the issuer's
/// save, by its caller) or Core's startup sync (the `System`
/// actor) it runs in. A change of groups alone is not recorded. Each change is reported only by the statement
/// which made it (see [WorkloadSync]), after its commit: the
/// re-sync following a save, or a second Core instance's startup
/// sync, finds nothing left to record.
pub fn record_workload_sync(sync: &WorkloadSync) {
  let mut updated = user_targets(&sync.disabled);
  updated.extend(user_targets(&sync.enabled));
  audit::record_targets(LogOperation::Update, updated);
  audit::record_targets(
    LogOperation::Delete,
    user_targets(&sync.deleted),
  );
}

fn log_workload_sync(issuer: &str, sync: &WorkloadSync) {
  if sync.is_empty() {
    return;
  }
  info!(
    "Synced the users of trusted issuer {issuer} with its rules | \
    deleted {}, disabled {}, enabled {}, regranted {}",
    sync.deleted.len(),
    sync.disabled.len(),
    sync.enabled.len(),
    sync.regranted
  );
}

/// The user a verified workload acts as (and whether this exchange
/// created it), see
/// [get_or_create_workload_user](crate::db::query::user::get_or_create_workload_user).
pub async fn get_or_create_workload_user(
  identity: WorkloadIdentity,
) -> mogh_error::Result<(UserRecord, bool)> {
  let subject = identity
    .claims
    .get("sub")
    .and_then(|subject| subject.as_str())
    .unwrap_or_default()
    .to_string();
  // The rule's groups are applied as stored, under the issuer's
  // lock, not as the auth server matched them.
  get_or_create(WorkloadUser {
    issuer_id: identity.issuer_id,
    rule_id: identity.rule_id,
    rule_name: identity.rule_name,
    subject,
  })
  .await
}

/// The auth server's `sync_workload_users`: brings the users of
/// the issuer's rules in line with them, see
/// [sync_workload_users](query::sync_workload_users). Called after
/// an update of a stored issuer (which already synced in its own
/// transaction, see [update_issuer]: nothing is left to do), and
/// for every issuer at startup ([sync_workload_users_on_startup]).
/// The rules are applied as stored, not as the auth server listed
/// them (`_rules`), which may be stale by now.
pub async fn sync_workload_users(
  issuer_id: String,
  _rules: Vec<WorkloadAccess>,
) -> mogh_error::Result<()> {
  let sync = query::sync_workload_users(&issuer_id).await?;
  record_workload_sync(&sync);
  log_workload_sync(&format!("'{issuer_id}'"), &sync);
  Ok(())
}

/// Brings the workload users in line with the trusted issuers when
/// Core starts: the auth server's [sync_all_workload_users] (each
/// issuer under its lock, read again under it, every issuer tried).
/// Issuers sync with their own writes already; the start brings
/// users in line which a failed sync left behind (a save is stored
/// before its sync), or which an earlier version wrote.
/// Last, the auth server hands the issuers and rules in effect to
/// [remove_workload_users_except], which deletes the users of any
/// other. Spawned once at Core startup; a failure is logged: the
/// next exchange of a rule still applies its groups, but its
/// user's enabled state waits for the next start (or the
/// issuer's next save).
///
/// ⚠️ It enables the users of every enabled rule of an enabled
/// issuer, including any disabled on the user itself before
/// `enabled` became the rule's: disable their rules instead.
pub async fn sync_workload_users_on_startup() {
  // Core's own work: each user it changes is a record of the
  // `System` actor (method `SyncWorkloadUsers`).
  audit::system_scoped("SyncWorkloadUsers", async {
    if let Err(e) =
      sync_all_workload_users(&super::CicadaAuthImpl).await
    {
      warn!(
        "Failed to sync the users of the trusted issuers | {:#}",
        e.error
      );
    }
  })
  .await
}

/// The auth server's `remove_workload_users_except`, at the end of
/// its sync of every issuer: deletes the workload users whose rule
/// is none of `live` (the issuers in effect, with the rules which
/// can have a user), nor of an issuer saved since the auth server
/// listed them. Such a
/// user can do nothing (no rule issues it tokens), it is clutter,
/// and its tokens stop working. Each deletion is a record of the
/// work it runs in (the startup sync's `System`).
pub async fn remove_workload_users_except(
  live: Vec<LiveIssuer>,
) -> mogh_error::Result<()> {
  let rules = live
    .into_iter()
    .flat_map(|issuer| {
      issuer
        .rule_ids
        .into_iter()
        .map(move |rule| (issuer.issuer_id.clone(), rule))
    })
    .collect::<Vec<_>>();
  let pruned = prune_workload_users(&rules).await?;
  if !pruned.is_empty() {
    info!(
      "Deleted {} workload user(s) whose rule no longer exists",
      pruned.len()
    );
    audit::record_targets(
      LogOperation::Delete,
      user_targets(&pruned),
    );
  }
  Ok(())
}
