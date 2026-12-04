//! A new install has no user, and whoever signs up first becomes the
//! admin. This means a race to the sign up form on any instance
//! others can reach, and a form to fill in for every install an automation
//! deploys. `init_admin_username` (with `init_admin_password`) has Core
//! create that user itself when it starts, before it takes
//! requests. It is created only while no user who can sign in exists,
//! so a restart, or a second Core on the same database, never makes another.
//! It is a regular user afterwards: rename it, change its password, delete
//! it once other admins exist. Nothing here fails the startup: an
//! install Core could not give its admin is in the state every
//! install was in before, with the reason in the log and the sign
//! up form still there.
//!
//! The admin can get a signing key with its user
//! (`init_admin_signing_key`, a public key, with the key's name,
//! expiry and source ip whitelist), so an automation holds a
//! credential before anyone logs in: the Terraform provider, or a
//! script, signs with the private key it generated itself. The key
//! is validated as `CreateSigningKey` validates one, before the
//! user is created, and inserted in the user's transaction: a key
//! setting Core refuses creates neither, so a fixed config and a
//! restart give both, where a user without its key would never be
//! retried.

use cicada_client::entities::{
  config::core::{
    CoreConfig, DEFAULT_INIT_ADMIN_PASSWORD, parse_expiry,
  },
  log::{LogOperation, LogTargetKind},
  signing_key::SigningKeyRecord,
};
use mogh_auth_server::AuthImpl as _;
use mogh_error::{
  AddStatusCode as _, StatusCode, anyhow::Context as _,
};
use tracing::{info, warn};

use crate::{
  audit::AuditTarget,
  auth::{CicadaAuthImpl, audit, normalize_cidr_whitelist},
  config::core_config,
  db::{
    query::{
      self,
      user::{FirstUser, FirstUserSigningKey},
    },
    records::UserRecord,
  },
};

/// The audit method the creation is recorded under, by the
/// `System` actor: one row targeting the user, and one its signing
/// key when it gets one.
const METHOD: &str = "CreateInitAdmin";

/// The init admin's signing key as the config gives it
/// (`init_admin_signing_key` with `init_admin_signing_key_name`,
/// `init_admin_signing_key_expires` and
/// `init_admin_signing_key_cidr_whitelist`), before validation.
#[derive(Debug, Clone)]
pub struct InitAdminSigningKey {
  /// The key's name (`init_admin_signing_key_name`).
  pub name: String,
  /// The public key, an Ed25519 key as PEM or base64 SPKI, which may
  /// be followed by the fingerprint of its ML-DSA-65 key
  /// (`<public key>.<fingerprint>`, `init_admin_signing_key`).
  pub public_key: String,
  /// The expiry (`init_admin_signing_key_expires`), see
  /// [parse_expiry].
  pub expires: String,
  /// The source ip whitelist
  /// (`init_admin_signing_key_cidr_whitelist`).
  pub cidr_whitelist: Vec<String>,
}

impl InitAdminSigningKey {
  /// The key the config describes: `None` without
  /// `init_admin_signing_key` (the loader drops an empty one).
  pub fn from_config(
    config: &CoreConfig,
  ) -> Option<InitAdminSigningKey> {
    let public_key = config.init_admin_signing_key.as_deref()?;
    Some(InitAdminSigningKey {
      name: config.init_admin_signing_key_name.clone(),
      public_key: public_key.to_string(),
      expires: config.init_admin_signing_key_expires.clone(),
      cidr_whitelist: config
        .init_admin_signing_key_cidr_whitelist
        .clone(),
    })
  }

  /// The key validated as `CreateSigningKey` validates one (400
  /// otherwise, naming the setting): the name as a key name, the
  /// public key an Ed25519 key, stored as a signed request names
  /// its signer (base64 spki der) with the fingerprint it is given
  /// with (enrolled from the start; required where Core only takes
  /// enrolled keys), the expiry counted from now, and the whitelist
  /// trimmed with each entry a CIDR range or ip.
  pub fn validated(self) -> mogh_error::Result<FirstUserSigningKey> {
    setting(
      CicadaAuthImpl.validate_api_key_name(&self.name),
      "init_admin_signing_key_name",
    )?;
    let (public_key, post_quantum) =
      normalize_public_key(&self.public_key)?;
    setting(
      super::post_quantum::require_fingerprint(
        post_quantum.as_deref(),
      ),
      "init_admin_signing_key",
    )?;
    let expires_at = expires_at(&self.expires)?;
    let cidr_whitelist = setting(
      normalize_cidr_whitelist(self.cidr_whitelist),
      "init_admin_signing_key_cidr_whitelist",
    )?;
    Ok(FirstUserSigningKey {
      name: self.name,
      public_key,
      post_quantum,
      expires_at,
      cidr_whitelist,
    })
  }
}

/// A refusal named after the config setting it is about, with its
/// status kept (400 for every validation).
fn setting<T>(
  result: mogh_error::Result<T>,
  setting: &str,
) -> mogh_error::Result<T> {
  result.map_err(|e| {
    mogh_error::Error::from(
      e.error.context(format!("Invalid '{setting}'")),
    )
    .status_code(e.status)
  })
}

/// The public key as signed requests are matched with (base64 spki
/// der), so a key given as PEM is stored in the form the middleware
/// returns, as the auth server's `CreateSigningKey` stores one, and
/// the fingerprint of its ML-DSA-65 key when it is given with it
/// (`<public key>.<fingerprint>`, `mogh_pki::pq::HybridPublicKey`).
/// BAD_REQUEST if it isn't an Ed25519 public key: signatures only
/// verify with one. The value is never repeated: it is public, but
/// an operator may have pasted the wrong thing.
fn normalize_public_key(
  public_key: &str,
) -> mogh_error::Result<(String, Option<String>)> {
  mogh_pki::pq::HybridPublicKey::parse(
    mogh_pki::PkiKind::Signature,
    public_key.trim(),
  )
  .map(|key| {
    (
      key.public_key.into_inner(),
      key
        .post_quantum
        .map(mogh_pki::pq::PqFingerprint::into_inner),
    )
  })
  .map_err(|e| {
    if e.is::<mogh_pki::WrongKeyAlgorithm>() {
      e.context(
        "Invalid 'init_admin_signing_key': signing keys are Ed25519 \
        keys",
      )
    } else {
      e.context(
        "Invalid 'init_admin_signing_key': not an Ed25519 public key \
        (PEM or base64 SPKI), alone or followed by '.' and the \
        fingerprint of its post-quantum key",
      )
    }
  })
  .status_code(StatusCode::BAD_REQUEST)
}

/// When a key created now expires, from the config's expiry (see
/// [parse_expiry]): `None` for never. BAD_REQUEST for an expiry
/// which doesn't parse, or lies past what a timestamp holds.
fn expires_at(
  expires: &str,
) -> mogh_error::Result<
  Option<cicada_client::entities::Iso8601Timestamp>,
> {
  let Some(duration) = parse_expiry(expires)
    .context("Invalid 'init_admin_signing_key_expires'")
    .status_code(StatusCode::BAD_REQUEST)?
  else {
    return Ok(None);
  };
  chrono::TimeDelta::from_std(duration)
    .ok()
    .and_then(|delta| chrono::Utc::now().checked_add_signed(delta))
    .map(Some)
    .context(
      "Invalid 'init_admin_signing_key_expires': too far in the future",
    )
    .status_code(StatusCode::BAD_REQUEST)
}

/// Gives a new install its init admin (see the module docs), from
/// the config: nothing without `init_admin_username`, or once a
/// user exists. Never fails the startup.
pub async fn create_init_admin_on_startup() {
  let config = core_config();
  let signing_key = InitAdminSigningKey::from_config(config);
  let Some(username) = config.init_admin_username.as_deref() else {
    if signing_key.is_some() {
      warn!(
        "'init_admin_signing_key' is set, but 'init_admin_username' \
        is not, so no init admin user, and no signing key, is \
        created: set 'init_admin_username' \
        (CICADA_INIT_ADMIN_USERNAME) to have both created"
      );
    }
    return;
  };
  // The user logs in with its password, which takes local auth:
  // created without it, it could not log in at all.
  if !config.local_auth {
    warn!(
      "'init_admin_username' is set, but 'local_auth' is off, so \
      the init admin user '{username}' is not created: it would log \
      in with its password. Set 'local_auth' (CICADA_LOCAL_AUTH) to \
      have it created"
    );
    return;
  }
  let with_key = signing_key.is_some();
  match create_init_admin(
    username,
    &config.init_admin_password,
    signing_key,
  )
  .await
  {
    Ok(Some(FirstUser { user, signing_key })) => {
      info!(
        "Created the init admin user '{}' (enabled admin) \
        from the config",
        user.username
      );
      if let Some(key) = signing_key {
        info!(
          "Created the signing key '{}' of the init admin user '{}' \
          from the config: {}, {}",
          key.name,
          user.username,
          match key.expires_at {
            Some(at) => format!("expires {}", at.to_rfc3339()),
            None => String::from("never expires"),
          },
          if key.cidr_whitelist.is_empty() {
            String::from("accepted from every ip")
          } else {
            format!("accepted from {}", key.cidr_whitelist.join(", "))
          }
        );
      }
      if config.init_admin_password == DEFAULT_INIT_ADMIN_PASSWORD {
        warn!(
          "The init admin user '{}' has the default password \
          ('init_admin_password' / CICADA_INIT_ADMIN_PASSWORD is \
          not set): change it after the first login",
          user.username
        );
      }
    }
    Ok(None) => {}
    Err(e) => warn!(
      "Failed to create the init admin user '{username}'{}: sign up \
      through the UI instead, or fix 'init_admin_username' / \
      'init_admin_password'{} (CICADA_INIT_ADMIN_USERNAME / \
      CICADA_INIT_ADMIN_PASSWORD{}) and restart | {:#}",
      if with_key { " and its signing key" } else { "" },
      if with_key {
        " / 'init_admin_signing_key*'"
      } else {
        ""
      },
      if with_key {
        " / CICADA_INIT_ADMIN_SIGNING_KEY*"
      } else {
        ""
      },
      e.error
    ),
  }
}

/// Creates the init admin (an enabled admin named `username`,
/// logging in with `password`) when no user who can sign in exists,
/// with `signing_key` when the config gives it one. `None` when one
/// does, or when one was created in between. The username and
/// password are validated as a sign up's are (400), the key as
/// `CreateSigningKey` validates one (400), all before anything is
/// created, and the creation is recorded against the `System`
/// actor: a row targeting the user, and one the key.
///
/// The check for an existing user is the insert's own
/// ([query::user::create_first_user]); a check up front only spares
/// the password hash when users exist, the usual start.
pub async fn create_init_admin(
  username: &str,
  password: &str,
  signing_key: Option<InitAdminSigningKey>,
) -> mogh_error::Result<Option<FirstUser>> {
  if !query::user::no_users_exist().await? {
    return Ok(None);
  }
  CicadaAuthImpl.validate_username(username)?;
  CicadaAuthImpl.validate_password(password)?;
  let signing_key = signing_key
    .map(InitAdminSigningKey::validated)
    .transpose()?;
  // Hashed as the auth server hashes a sign up's password (bcrypt
  // takes tens of milliseconds by design): off the runtime's
  // threads, within the budget logins share.
  let hashed_password = mogh_auth_server::hash_password(
    password,
    CicadaAuthImpl.local_auth_bcrypt_cost(),
  )
  .await?;
  audit::system_scoped(METHOD, async {
    let Some(created) = query::user::create_first_user(
      username.to_string(),
      hashed_password,
      signing_key,
    )
    .await?
    else {
      info!(
        "A user signed up meanwhile, so the init admin user \
        '{username}' was not created"
      );
      return Ok(None);
    };
    audit::record_targets(LogOperation::Create, targets(&created));
    Ok(Some(created))
  })
  .await
}

/// The records' targets: the user by id and name, and its signing
/// key when it got one.
fn targets(created: &FirstUser) -> Vec<AuditTarget> {
  let FirstUser { user, signing_key } = created;
  user_target(user)
    .into_iter()
    .chain(signing_key.as_ref().and_then(signing_key_target))
    .collect()
}

fn user_target(user: &UserRecord) -> Option<AuditTarget> {
  audit::user_target(&user.id.0).map(|t| t.named(&user.username))
}

fn signing_key_target(key: &SigningKeyRecord) -> Option<AuditTarget> {
  AuditTarget::id(LogTargetKind::SigningKey, &key.id)
    .map(|t| t.named(&key.name))
}

#[cfg(test)]
mod tests {
  use mogh_pki::{EncodedKeyPair, PkiKind};

  use super::*;

  /// The key settings are validated as `CreateSigningKey` validates
  /// a key, naming the setting: a PEM key is stored as base64 spki,
  /// the whitelist trimmed, the expiry counted from now.
  #[test]
  fn the_signing_key_settings_are_validated() {
    let pair = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let key =
      |public_key: &str, expires: &str, whitelist: &[&str]| {
        InitAdminSigningKey {
          name: String::from("terraform"),
          public_key: public_key.to_string(),
          expires: expires.to_string(),
          cidr_whitelist: whitelist
            .iter()
            .map(|s| s.to_string())
            .collect(),
        }
      };
    let before = chrono::Utc::now();
    let valid = key(
      &pair.public.as_pem(),
      "90d",
      &[" 10.0.0.0/8 ", "", "192.168.1.1"],
    )
    .validated()
    .unwrap();
    assert_eq!(valid.name, "terraform");
    assert_eq!(valid.public_key, pair.public.as_str());
    assert_eq!(valid.cidr_whitelist, ["10.0.0.0/8", "192.168.1.1"]);
    let expires_at = valid.expires_at.unwrap();
    let ninety_days = chrono::TimeDelta::days(90);
    assert!(expires_at >= before + ninety_days);
    assert!(expires_at <= chrono::Utc::now() + ninety_days);
    // Base64 spki as given, never expiring, no whitelist.
    let valid =
      key(pair.public.as_str(), "0", &[]).validated().unwrap();
    assert_eq!(valid.public_key, pair.public.as_str());
    assert_eq!(valid.expires_at, None);
    assert!(valid.cidr_whitelist.is_empty());

    let x25519 = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
    for (key, setting) in [
      (key("not a key", "0", &[]), "init_admin_signing_key"),
      (
        key(x25519.public.as_str(), "0", &[]),
        "init_admin_signing_key",
      ),
      (
        key(pair.public.as_str(), "90", &[]),
        "init_admin_signing_key_expires",
      ),
      (
        key(pair.public.as_str(), "soon", &[]),
        "init_admin_signing_key_expires",
      ),
      (
        key(pair.public.as_str(), "0", &["10.0.0.0/8", "nope"]),
        "init_admin_signing_key_cidr_whitelist",
      ),
      (
        InitAdminSigningKey {
          name: String::from("   "),
          ..key(pair.public.as_str(), "0", &[])
        },
        "init_admin_signing_key_name",
      ),
      (
        InitAdminSigningKey {
          name: "n".repeat(201),
          ..key(pair.public.as_str(), "0", &[])
        },
        "init_admin_signing_key_name",
      ),
    ] {
      let e = key.validated().unwrap_err();
      assert_eq!(
        e.status,
        StatusCode::BAD_REQUEST,
        "{setting}: {:#}",
        e.error
      );
      let message = format!("{:#}", e.error);
      assert!(message.contains(setting), "{setting}: {message}");
      // The value is never repeated.
      assert!(!message.contains("not a key"), "{message}");
    }
  }

  /// The key may be given with the fingerprint of its ML-DSA-65 key
  /// (`<public key>.<fingerprint>`): stored with it, enrolled from
  /// the start. A fingerprint which is none is refused, and so is a
  /// key without one where Core only takes enrolled keys.
  #[test]
  fn the_signing_key_may_come_with_its_fingerprint() {
    use mogh_auth_client::config::PostQuantumSignatures;
    let pair = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
    let hybrid = pair.hybrid_public_key(PkiKind::Signature).unwrap();
    let fingerprint =
      hybrid.post_quantum.clone().unwrap().into_inner();
    let key = |public_key: String| InitAdminSigningKey {
      name: String::from("terraform"),
      public_key,
      expires: String::from("0"),
      cidr_whitelist: Vec::new(),
    };
    let valid = key(hybrid.to_string()).validated().unwrap();
    assert_eq!(valid.public_key, pair.public.as_str());
    assert_eq!(
      valid.post_quantum.as_deref(),
      Some(fingerprint.as_str())
    );
    // PEM followed by the fingerprint.
    let valid =
      key(format!("{}.{fingerprint}", pair.public.as_pem()))
        .validated()
        .unwrap();
    assert_eq!(valid.public_key, pair.public.as_str());
    assert_eq!(
      valid.post_quantum.as_deref(),
      Some(fingerprint.as_str())
    );
    let plain =
      key(pair.public.as_str().to_string()).validated().unwrap();
    assert_eq!(plain.post_quantum, None);
    let e =
      key(format!("{}.not-a-fingerprint", pair.public.as_str()))
        .validated()
        .unwrap_err();
    assert_eq!(e.status, StatusCode::BAD_REQUEST);
    assert!(
      format!("{:#}", e.error).contains("init_admin_signing_key"),
      "{:#}",
      e.error
    );
    // Only enrolled keys taken: one without its fingerprint is no key
    // Core would take a request of.
    super::super::post_quantum::TEST_POLICY.sync_scope(
      PostQuantumSignatures::Required,
      || {
        let e = key(pair.public.as_str().to_string())
          .validated()
          .unwrap_err();
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
        let message = format!("{:#}", e.error);
        assert!(
          message.contains("init_admin_signing_key"),
          "{message}"
        );
        assert!(
          message.contains(
            super::super::post_quantum::FINGERPRINT_REQUIRED
          ),
          "{message}"
        );
        key(hybrid.to_string()).validated().unwrap();
      },
    );
  }

  /// Nothing without the public key; with it, the other settings
  /// come along, defaults included.
  #[test]
  fn the_key_is_read_from_the_config() {
    let mut config = CoreConfig::default();
    assert!(InitAdminSigningKey::from_config(&config).is_none());
    config.init_admin_signing_key =
      Some(String::from("MCowBQYDK2VwAyEAx"));
    let key = InitAdminSigningKey::from_config(&config).unwrap();
    assert_eq!(key.public_key, "MCowBQYDK2VwAyEAx");
    assert_eq!(key.name, "init-admin");
    assert_eq!(key.expires, "0");
    assert!(key.cidr_whitelist.is_empty());
  }
}
