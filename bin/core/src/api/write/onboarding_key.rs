use cicada_client::api::write::{
  BatchDeleteOnboardingKeys, CreateOnboardingKey,
  CreateOnboardingKeyResponse, DeleteOnboardingKey,
  UpdateOnboardingKey,
};
use cicada_client::entities::capability::Capability;
use cicada_client::entities::onboarding_key::OnboardingKeyRecord;
use mogh_auth_server::rand::random_string;
use mogh_error::{
  AddStatusCodeError as _, StatusCode,
  anyhow::{Context as _, anyhow},
};
use mogh_pki::EncodedKeyPair;
use mogh_resolver::Resolve;

use crate::api::read::redact_unreached;
use crate::{
  api::write::{WriteArgs, in_request_order},
  auth::{normalize_cidr_whitelist, normalize_opt_cidr_whitelist},
  db::{
    query::{self, onboarding_key::CreateOnboardingKeyQuery},
    sql::expires_at_from_millis,
  },
  names::{principal_groups, validate_label},
  permission::{Access, ensure_may_assign_groups},
};

/// The refusal of a chosen onboarding private key Core does not
/// take (see [chosen_public_key]), naming the forms it takes and
/// never the value. The UI's create dialog and the Terraform
/// provider's validator refuse the same values with this text.
pub const INVALID_CHOSEN_KEY: &str = "Invalid onboarding private key: give an Ed25519 private key as PKCS#8 (PEM or base64 DER) or exactly 32 raw bytes, or leave it empty to have one generated";

/// The trusted issuer rule a key is bound to, from a request's
/// `rule_id` and `issuer_id` (trimmed): the rule, with the issuer
/// when given (else it is taken from the rule, see
/// [resolve_rule](crate::auth::trusted_issuer::resolve_rule)). An
/// `issuer_id` without a `rule_id` is a 400: the rule names the
/// binding.
fn bound_rule(
  issuer_id: Option<&str>,
  rule_id: Option<&str>,
) -> mogh_error::Result<Option<(Option<String>, String)>> {
  let given = |value: Option<&str>| {
    value
      .map(str::trim)
      .filter(|value| !value.is_empty())
      .map(str::to_string)
  };
  match (given(issuer_id), given(rule_id)) {
    (None, None) => Ok(None),
    (issuer_id, Some(rule_id)) => Ok(Some((issuer_id, rule_id))),
    (Some(_), None) => Err(
      anyhow!(
        "issuer_id without rule_id: a key is bound to a rule, give rule_id (the rule's issuer is taken from it, issuer_id is optional)"
      )
      .status_code(StatusCode::BAD_REQUEST),
    ),
  }
}

/// The public key of a chosen onboarding private key, with the
/// fingerprint of its ML-DSA-65 key ([enrolled_public_key]).
///
/// mogh_pki reads a value of 32 bytes or fewer as the raw Ed25519
/// seed, zero padded, where it takes any form
/// ([EncodedKeyPair::from_private_key]): `prod` would be a key whose
/// private half anyone derives from the word, and only the per-ip
/// refusal limits stand between a dictionary and the onboarding
/// key's groups. A chosen key is taken as mogh_pki takes a key
/// given inline ([EncodedKeyPair::from_inline_key]): PKCS#8 (PEM,
/// or the base64 DER of its body) or exactly 32 raw bytes, the size
/// of the generated `O_..._O` keys and of the seed itself, used as
/// given; a value reading as the path of a key file is refused
/// rather than taken as the key its text would make (Core reads no
/// key files for it). Every refusal is a 400 with
/// [INVALID_CHOSEN_KEY], mogh_pki's reason below it, never the
/// value.
fn chosen_public_key(
  private_key: &str,
) -> mogh_error::Result<(String, String)> {
  let pair = EncodedKeyPair::from_inline_key(
    mogh_pki::PkiKind::Signature,
    private_key,
  )
  .map_err(|e| {
    e.context(INVALID_CHOSEN_KEY)
      .status_code(StatusCode::BAD_REQUEST)
  })?;
  enrolled_public_key(&pair)
}

/// The public key of a key pair Core holds the private key of (one
/// it generated, or was given), with the fingerprint of the
/// ML-DSA-65 key derived from it: stored with it, the key is
/// enrolled from its creation. A bootstrap credential used by
/// Cicada's own clients alone: enrolling it by its first request
/// would protect nothing. Also a recovery key's
/// ([CreateRecoveryKey](cicada_client::api::write::CreateRecoveryKey)).
///
/// The clients of Cicada sign with the two keys. The TypeScript
/// client does this only in a runtime that has ML-DSA-65. Because of
/// this, it must use such a runtime for an onboarding key or a
/// recovery key, unless `signed_request_post_quantum_signatures` is
/// `optional`.
pub fn enrolled_public_key(
  pair: &EncodedKeyPair,
) -> mogh_error::Result<(String, String)> {
  let (public_key, post_quantum) = pair
    .hybrid_public_key(mogh_pki::PkiKind::Signature)
    .and_then(|hybrid| {
      // mogh_pki derives the ML-DSA-65 key of an Ed25519 key from
      // its seed: only a key of another algorithm can lack one.
      let post_quantum = hybrid
        .post_quantum
        .context("The key has no ML-DSA-65 key")?;
      Ok((hybrid.public_key, post_quantum))
    })
    .context("Failed to derive the post-quantum key")?;
  Ok((public_key.into_inner(), post_quantum.into_inner()))
}

impl Resolve<WriteArgs> for CreateOnboardingKey {
  #[instrument(
    "CreateOnboardingKey",
    skip_all,
    fields(
      operator = %client,
      onboarding_key = super::span::text(&self.name),
      enabled = self.enabled,
      expires = self.expires,
      groups = super::span::debug(&self.groups),
      cidr_whitelist = super::span::debug(&self.cidr_whitelist),
      issuer_id = super::span::opt_text(&self.issuer_id),
      rule_id = super::span::opt_text(&self.rule_id),
      device_delete_after_disconnect_secs =
        self.device_delete_after_disconnect_secs,
    )
  )]
  async fn resolve(
    self,
    args @ WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::OnboardingKeyCreate)?;
    client.can_mint_credentials()?;
    // A credential outliving the session: from a session, a recent
    // login (D16).
    args.require_recent_login()?;
    let name = validate_label("onboarding key", &self.name)?;

    // Bound to a trusted issuer rule: no key pair, the rule has to
    // exist (400 otherwise, naming what is missing), and names its
    // issuer unless one is given.
    let bound =
      bound_rule(self.issuer_id.as_deref(), self.rule_id.as_deref())?;
    let chosen = self
      .private_key
      .as_deref()
      .filter(|private_key| !private_key.trim().is_empty());
    let (private_key, enrolled, bound) = match (bound, chosen) {
      (Some(_), Some(_)) => {
        return Err(
          anyhow!(
            "An onboarding key bound to a trusted issuer rule holds no key pair: leave private_key out, or rule_id"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      (Some((issuer_id, rule_id)), None) => {
        let issuer_id = crate::auth::trusted_issuer::resolve_rule(
          issuer_id.as_deref(),
          &rule_id,
        )
        .await?;
        (String::new(), None, Some((issuer_id, rule_id)))
      }
      // A chosen key Core does not take (a short or path-looking
      // value, the all-zero key, an X25519 key from before requests
      // were signed with Ed25519) is the caller's to fix: 400.
      (None, Some(private_key)) => {
        let enrolled = chosen_public_key(private_key)?;
        (private_key.to_string(), Some(enrolled), None)
      }
      (None, None) => {
        let private_key = format!("O_{}_O", random_string(28));
        let enrolled = enrolled_public_key(
          &EncodedKeyPair::from_private_key(
            mogh_pki::PkiKind::Signature,
            &private_key,
          )
          .context("Failed to derive the onboarding public key")?,
        )?;
        (private_key, Some(enrolled), None)
      }
    };
    let (issuer_id, rule_id) = bound.unzip();
    // A key pair is stored with its fingerprint, a key bound to a
    // rule with neither.
    let (public_key, post_quantum) = enrolled.unzip();

    let expires = expires_at_from_millis(self.expires)?;
    // Within the caller's managed groups, and the devices it
    // onboards granted nothing the caller does not hold.
    let groups = self
      .groups
      .map(|groups| principal_groups("groups", groups))
      .transpose()?;
    let device_groups = groups.as_deref().unwrap_or_default();
    access.ensure_reaches(
      Capability::OnboardingKeyCreate,
      device_groups,
    )?;
    ensure_may_assign_groups(&access, device_groups, false).await?;

    let created = query::onboarding_key::create_onboarding_key(
      CreateOnboardingKeyQuery {
        name,
        enabled: self.enabled,
        groups,
        public_key,
        post_quantum,
        issuer_id,
        rule_id,
        expires_at: expires,
        cidr_whitelist: normalize_cidr_whitelist(
          self.cidr_whitelist.unwrap_or_default(),
        )?,
        device_key_max_age_secs: query::device::validate_key_max_age(
          self.device_key_max_age_secs,
        )?,
        device_delete_after_disconnect_secs:
          query::device::validate_delete_after_disconnect(
            self.device_delete_after_disconnect_secs,
          )?,
      },
    )
    .await?;

    // The record on the reads' tier (its public key with
    // `onboarding_key:read`); the private key is the write's own
    // answer, handed out this once.
    Ok(CreateOnboardingKeyResponse {
      private_key,
      created: served(&access, created),
    })
  }
}

//

impl Resolve<WriteArgs> for UpdateOnboardingKey {
  #[instrument(
    "UpdateOnboardingKey",
    skip_all,
    fields(
      operator = %client,
      onboarding_key = super::span::id(&self.id),
      name = super::span::opt_text(&self.name),
      enabled = self.enabled,
      groups = super::span::debug(&self.groups),
      cidr_whitelist = super::span::debug(&self.cidr_whitelist),
    )
  )]
  async fn resolve(
    mut self,
    args @ WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::OnboardingKeyUpdate)?;
    // The key is within the caller's managed groups, before and
    // after: checked first, so nothing below answers about a key
    // out of reach (checked against the groups read now, which the
    // locked row must still hold: 409 otherwise).
    let current =
      query::onboarding_key::get_onboarding_key(&self.id.0).await?;
    access.ensure_reaches_target(
      Capability::OnboardingKeyUpdate,
      &current.groups,
    )?;
    // A new public key makes whoever holds its private key the
    // onboarding key's holder, and another rule whoever that rule
    // accepts: a credential, like the create's (and like it, from
    // a session, a recent login: D16).
    let rebinding =
      self.issuer_id.is_some() || self.rule_id.is_some();
    let rekeys = self.public_key.is_some() || rebinding;
    if rekeys {
      client.can_mint_credentials()?;
      args.require_recent_login()?;
      // A key is what it was created as: a key pair takes a public
      // key, a key bound to a rule another rule, which has to
      // exist: the rule given (its issuer given too, or taken from
      // it), or the rule kept and another issuer given.
      let bound = current.public_key.is_empty();
      if bound && self.public_key.is_some() {
        return Err(
          anyhow!(
            "This onboarding key is bound to a trusted issuer rule and holds no key pair: it takes no public key"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      if !bound && rebinding {
        return Err(
          anyhow!(
            "This onboarding key is a key pair: rule_id (and issuer_id) are for a key created bound to a trusted issuer rule"
          )
          .status_code(StatusCode::BAD_REQUEST),
        );
      }
      if rebinding {
        let given = |value: &Option<String>| {
          value
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
        };
        let rule_given = given(&self.rule_id);
        let rule_id = rule_given
          .clone()
          .unwrap_or_else(|| current.rule_id.clone());
        // With a rule given and no issuer, the rule's issuer: the
        // key may move to a rule of another issuer.
        let issuer_id = match (given(&self.issuer_id), rule_given) {
          (Some(issuer_id), _) => Some(issuer_id),
          (None, None) => Some(current.issuer_id.clone()),
          (None, Some(_)) => None,
        };
        let issuer_id = crate::auth::trusted_issuer::resolve_rule(
          issuer_id.as_deref(),
          &rule_id,
        )
        .await?;
        self.issuer_id = Some(issuer_id);
        self.rule_id = Some(rule_id);
      }
    }
    if let Some(name) = self.name.as_deref() {
      self.name = Some(validate_label("onboarding key", name)?);
    }
    self.groups = self
      .groups
      .take()
      .map(|groups| principal_groups("groups", groups))
      .transpose()?;
    self.cidr_whitelist =
      normalize_opt_cidr_whitelist(self.cidr_whitelist.take())?;
    // The groups its devices gain grant nothing the caller does not
    // hold. A new credential hands the caller every device the key
    // onboards: then all the groups do (the subset rule, as at
    // create).
    if let Some(groups) = &self.groups {
      access
        .ensure_reaches(Capability::OnboardingKeyUpdate, groups)?;
    }
    let groups = self.groups.as_ref().unwrap_or(&current.groups);
    let assigned = if rekeys {
      groups.clone()
    } else {
      groups
        .iter()
        .filter(|group| !current.groups.contains(group))
        .cloned()
        .collect::<Vec<_>>()
    };
    ensure_may_assign_groups(&access, &assigned, false).await?;
    let regroups = self.groups.is_some();
    let check = |groups: &[String]| {
      access.ensure_reaches_target(
        Capability::OnboardingKeyUpdate,
        groups,
      )?;
      if regroups && groups != current.groups.as_slice() {
        return Err(super::user::groups_changed());
      }
      Ok(())
    };
    let key = query::onboarding_key::update_onboarding_key_checked(
      self, check,
    )
    .await?;
    Ok(served(&access, key))
  }
}

//

impl Resolve<WriteArgs> for DeleteOnboardingKey {
  #[instrument(
    "DeleteOnboardingKey",
    skip_all,
    fields(
      operator = %client,
      onboarding_key = super::span::id(&self.id),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::OnboardingKeyDelete)?;
    let key = query::onboarding_key::delete_onboarding_key_checked(
      self.id.0,
      |groups| {
        access.ensure_reaches_target(
          Capability::OnboardingKeyDelete,
          groups,
        )
      },
    )
    .await?;
    Ok(served(&access, key))
  }
}

impl Resolve<WriteArgs> for BatchDeleteOnboardingKeys {
  #[instrument(
    "BatchDeleteOnboardingKeys",
    skip_all,
    fields(
      operator = %client,
      ids = super::span::ids(&self.ids),
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::OnboardingKeyDelete)?;
    // The keys outside the caller's managed groups are left out.
    let mut deleted =
      query::onboarding_key::batch_delete_onboarding_keys(
        self.ids.clone(),
        access.group_entries(Capability::OnboardingKeyDelete),
      )
      .await?;
    in_request_order(&mut deleted, &self.ids, |key| &key.id);
    Ok(deleted)
  }
}

/// The key record a write answers with, on the tier of the reads
/// ([redact_unreached]): its keys with `onboarding_key:read` reaching it.
fn served(
  access: &Access,
  mut record: OnboardingKeyRecord,
) -> OnboardingKeyRecord {
  redact_unreached(access, std::slice::from_mut(&mut record));
  record
}
