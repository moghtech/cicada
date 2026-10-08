use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::login_provider::LoginProviderRecord,
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListLoginProviders",
  description = "List the external login providers stored on the database.",
  request_body(content = ListLoginProviders),
  responses(
    (status = 200, description = "List of login providers", body = [LoginProviderRecord]),
    (status = 403, description = "Super admin only", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_login_providers() {}

/// List the external login providers stored on the database, in
/// creation order: their identity, status, configuration (client
/// secret blanked) and the encryption key their client secret rests
/// under. Super admin only, like the providers' management.
///
/// The providers' configuration is managed (and listed, by super
/// admins) over the auth api: `provider_id` joins a record with
/// the auth api's `ListExternalLoginProviders` item. Providers
/// from the Core config are not stored and do not appear here.
/// Response: [ListLoginProvidersResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListLoginProvidersResponse)]
#[error(mogh_error::Error)]
pub struct ListLoginProviders {}

/// Response for [ListLoginProviders].
#[typeshare]
pub type ListLoginProvidersResponse = Vec<LoginProviderRecord>;
