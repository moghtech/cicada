use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::trusted_issuer::TrustedIssuerRecord,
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
    (status = 403, description = "Super admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_trusted_issuers() {}

/// List the token issuers trusted for workload identity stored on
/// the database, in creation order: the id the audit log names
/// each by, next to its auth id. Super admin only, like the
/// issuers' management (and ListLoginProviders): 403 otherwise.
///
/// The issuers' configuration is managed (and listed, by super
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
