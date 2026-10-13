use cicada_client::{
  api::read::*, entities::trusted_issuer::TrustedIssuerRuleItem,
};
use mogh_resolver::Resolve;

use crate::{api::read::ReadArgs, db::query};

/// Super admin only, like the issuers' management (and
/// ListLoginProviders): the records carry the issuers'
/// configuration.
impl Resolve<ReadArgs> for ListTrustedIssuers {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.super_admin_only()?;
    query::trusted_issuer::list_trusted_issuer_records().await
  }
}

/// Admin only: ids, names and status of the issuers in force (the
/// Core config's and the stored ones, as the auth server lists
/// them, skipping the invalid) and their rules, with the onboarding
/// key bound to each rule. Nothing of what a rule accepts, which
/// stays with [ListTrustedIssuers] (super admins): what an admin
/// binding an onboarding key picks from.
impl Resolve<ReadArgs> for ListTrustedIssuerRules {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    client.admin_only()?;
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
              let key =
                bound.iter().find(|(issuer_id, rule_id, _, _)| {
                  *issuer_id == issuer.id && *rule_id == rule.id
                });
              TrustedIssuerRuleItem {
                issuer_id: issuer.id.clone(),
                issuer_name: issuer.name.clone(),
                issuer_enabled: issuer.enabled,
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                rule_enabled: rule.enabled,
                onboarding_key_id: key
                  .map(|(_, _, id, _)| id.clone()),
                onboarding_key_name: key
                  .map(|(_, _, _, name)| name.clone()),
              }
            })
            .collect::<Vec<_>>()
        })
        .collect(),
    )
  }
}
