use cicada_client::entities::capability::Capability;
use cicada_client::{
  api::read::*, entities::trusted_issuer::TrustedIssuerRuleItem,
};
use mogh_resolver::Resolve;

use crate::{api::read::ReadArgs, db::query, permission::Access};

/// Admin only, like the issuers' management (and
/// ListLoginProviders): the records carry the issuers'
/// configuration.
impl Resolve<ReadArgs> for ListTrustedIssuers {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
    query::trusted_issuer::list_trusted_issuer_records().await
  }
}

/// Ids, names and status of the issuers in force (as the auth
/// server lists them, skipping the invalid) and their rules, with
/// whether an onboarding key is bound to each: what a client
/// binding an onboarding key picks from, so any onboarding key
/// capability lists them. Nothing of what a rule accepts, which
/// stays with [ListTrustedIssuers] (admins). The bound key's id and
/// name only where the client sees the key, like the keys' own
/// listing: `bound` still tells a rule outside them is taken.
impl Resolve<ReadArgs> for ListTrustedIssuerRules {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    let access = Access::of(client).await?;
    access.require(Capability::OnboardingKeyList)?;
    let issuers =
      mogh_auth_server::provider::workload::list_trusted_issuers(
        &crate::auth::CicadaAuthImpl,
      )
      .await?;
    let bound = query::onboarding_key::list_bound_keys().await?;
    Ok(
      issuers
        .into_iter()
        .flat_map(|resolved| {
          let issuer = resolved.issuer;
          issuer
            .rules
            .iter()
            .map(|rule| {
              let key = bound.iter().find(|key| {
                key.issuer_id == issuer.id && key.rule_id == rule.id
              });
              let seen = key.filter(|key| {
                access
                  .reaches(Capability::OnboardingKeyList, &key.groups)
              });
              TrustedIssuerRuleItem {
                issuer_id: issuer.id.clone(),
                issuer_name: issuer.name.clone(),
                issuer_enabled: issuer.enabled,
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                rule_enabled: rule.enabled,
                bound: key.is_some(),
                onboarding_key_id: seen.map(|key| key.id.clone()),
                onboarding_key_name: seen.map(|key| key.name.clone()),
              }
            })
            .collect::<Vec<_>>()
        })
        .collect(),
    )
  }
}
