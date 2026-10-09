use cicada_client::api::write::{
  BatchDeleteOnboardingKeys, CreateOnboardingKey,
  CreateOnboardingKeyResponse, DeleteOnboardingKey,
  UpdateOnboardingKey,
};
use mogh_auth_server::rand::random_string;
use mogh_error::{
  AddStatusCodeError as _, StatusCode, anyhow::Context as _,
};
use mogh_pki::EncodedKeyPair;
use mogh_resolver::Resolve;

use crate::{
  api::write::{WriteArgs, in_request_order},
  auth::{normalize_cidr_whitelist, normalize_opt_cidr_whitelist},
  db::{
    query::{self, onboarding_key::CreateOnboardingKeyQuery},
    sql::expires_at_from_millis,
  },
  names::{normalize_groups, validate_label},
};

/// The refusal of a chosen onboarding private key Core does not
/// take (see [chosen_public_key]), naming the forms it takes and
/// never the value. The UI's create dialog and the Terraform
/// provider's validator refuse the same values with this text.
pub const INVALID_CHOSEN_KEY: &str = "Invalid onboarding private key: give an Ed25519 private key as PKCS#8 (PEM or base64 DER) or exactly 32 raw bytes, or leave it empty to have one generated";

/// The public key of a chosen onboarding private key.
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
) -> mogh_error::Result<String> {
  EncodedKeyPair::from_inline_key(
    mogh_pki::PkiKind::Signature,
    private_key,
  )
  .map(|pair| pair.public.into_inner())
  .map_err(|e| {
    e.context(INVALID_CHOSEN_KEY)
      .status_code(StatusCode::BAD_REQUEST)
  })
}

impl Resolve<WriteArgs> for CreateOnboardingKey {
  #[instrument(
    "CreateOnboardingKey",
    skip_all,
    fields(
      operator = %client,
      onboarding_key = self.name,
      enabled = self.enabled,
      expires = self.expires,
      groups = ?self.groups,
      cidr_whitelist = ?self.cidr_whitelist,
    )
  )]
  async fn resolve(
    self,
    args @ WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    client.can_mint_credentials()?;
    // A credential outliving the session: from a session, a recent
    // login (D16).
    args.require_recent_login()?;
    let name = validate_label("onboarding key", &self.name)?;

    // A chosen key Core does not take (a short or path-looking
    // value, the all-zero key, an X25519 key from before requests
    // were signed with Ed25519) is the caller's to fix: 400.
    let (private_key, public_key) = if let Some(private_key) =
      self.private_key
      && !private_key.trim().is_empty()
    {
      let public_key = chosen_public_key(&private_key)?;
      (private_key, public_key)
    } else {
      let private_key = format!("O_{}_O", random_string(28));
      let public_key = EncodedKeyPair::from_private_key(
        mogh_pki::PkiKind::Signature,
        &private_key,
      )
      .context("Failed to derive the onboarding public key")?
      .public
      .into_inner();
      (private_key, public_key)
    };

    let expires = expires_at_from_millis(self.expires)?;

    let created = query::onboarding_key::create_onboarding_key(
      CreateOnboardingKeyQuery {
        name,
        enabled: self.enabled,
        groups: self.groups.map(normalize_groups),
        public_key,
        expires_at: expires,
        cidr_whitelist: normalize_cidr_whitelist(
          self.cidr_whitelist.unwrap_or_default(),
        )?,
        device_key_max_age_secs: query::device::validate_key_max_age(
          self.device_key_max_age_secs,
        )?,
      },
    )
    .await?;

    Ok(CreateOnboardingKeyResponse {
      private_key,
      created,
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
      onboarding_key = self.id.0,
      name = self.name,
      enabled = self.enabled,
      groups = ?self.groups,
      cidr_whitelist = ?self.cidr_whitelist,
    )
  )]
  async fn resolve(
    mut self,
    args @ WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    // A new public key makes whoever holds its private key the
    // onboarding key's holder: a credential, like the create's
    // (and like it, from a session, a recent login: D16).
    if self.public_key.is_some() {
      client.can_mint_credentials()?;
      args.require_recent_login()?;
    }
    if let Some(name) = self.name.as_deref() {
      self.name = Some(validate_label("onboarding key", name)?);
    }
    self.groups = self.groups.take().map(normalize_groups);
    self.cidr_whitelist =
      normalize_opt_cidr_whitelist(self.cidr_whitelist.take())?;
    query::onboarding_key::update_onboarding_key(self).await
  }
}

//

impl Resolve<WriteArgs> for DeleteOnboardingKey {
  #[instrument(
    "DeleteOnboardingKey",
    skip_all,
    fields(
      operator = %client,
      onboarding_key = self.id.0,
    )
  )]
  async fn resolve(
    self,
    WriteArgs { client, .. }: &WriteArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::onboarding_key::delete_onboarding_key(self.id.0).await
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
    client.admin_only()?;
    let mut deleted =
      query::onboarding_key::batch_delete_onboarding_keys(
        self.ids.clone(),
      )
      .await?;
    in_request_order(&mut deleted, &self.ids, |key| &key.id);
    Ok(deleted)
  }
}
