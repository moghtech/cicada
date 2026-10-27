use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::trusted_issuer::{
    TrustedIssuerRecord, TrustedIssuerRuleItem,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListTrustedIssuers",
  description = "List the trusted issuers stored on the database.",
  request_body(content = ListTrustedIssuers),
  responses(
    (status = 200, description = "List of trusted issuers", body = [TrustedIssuerRecord]),
    (status = 403, description = "Admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_trusted_issuers() {}

/// List the token issuers trusted for workload identity stored on
/// the database, in creation order: the id the audit log names
/// each by, next to its auth id. Admin only, like the
/// issuers' management (and ListLoginProviders): 403 otherwise.
///
/// The issuers' configuration is managed (and listed, by
/// admins) over the auth api: `issuer_id` joins a record with the
/// auth api's `ListTrustedIssuers` item. Issuers from the Core
/// config are not stored and do not appear here.
/// Response: [ListTrustedIssuersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListTrustedIssuersResponse)]
#[error(mogh_error::Error)]
pub struct ListTrustedIssuers {}

/// Response for [ListTrustedIssuers].
#[typeshare]
pub type ListTrustedIssuersResponse = Vec<TrustedIssuerRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListTrustedIssuerRules",
  description = "List the rules of every trusted issuer by id and name, for binding onboarding keys.",
  request_body(content = ListTrustedIssuerRules),
  responses(
    (status = 200, description = "The rules, issuers in the order the auth api lists them (the Core config's first)", body = [TrustedIssuerRuleItem]),
    (status = 403, description = "Needs onboarding_key:list, which every onboarding_key capability implies", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_trusted_issuer_rules() {}

/// List the rules of every trusted issuer in force (the Core
/// config's and the stored ones) by id and name, with whether an
/// onboarding key is bound to each: what a client binding an
/// onboarding key to a rule picks from. The bound key's id and name
/// come only where the client sees the key (its onboarding key
/// capabilities reach the key's groups). Needs
/// `onboarding_key:list`, which every onboarding key capability
/// implies (403 otherwise), unlike the issuers' configuration,
/// which stays admin only ([ListTrustedIssuers]): ids, names and
/// status say nothing of what a rule accepts.
/// Response: [ListTrustedIssuerRulesResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListTrustedIssuerRulesResponse)]
#[error(mogh_error::Error)]
pub struct ListTrustedIssuerRules {}

/// Response for [ListTrustedIssuerRules].
#[typeshare]
pub type ListTrustedIssuerRulesResponse = Vec<TrustedIssuerRuleItem>;
