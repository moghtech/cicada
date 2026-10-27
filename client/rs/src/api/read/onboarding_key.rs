use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::read::CicadaReadRequest,
  entities::onboarding_key::{
    OnboardingKeyId, OnboardingKeyRecord, OnboardingKeySortBy,
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/ListOnboardingKeys",
  description = "List onboarding keys.",
  request_body(content = ListOnboardingKeys),
  responses(
    (status = 200, description = "List of onboarding keys", body = [OnboardingKeyRecord]),
    (status = 403, description = "Needs onboarding_key:list, which every onboarding_key capability implies", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn list_onboarding_keys() {}

/// List the onboarding keys within the caller's managed groups.
/// Needs `onboarding_key:list`, which every `onboarding_key`
/// capability implies, and lists the keys it reaches. Their public
/// key comes only where `onboarding_key:read` reaches the key:
/// cleared otherwise.
/// Response: [ListOnboardingKeysResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(ListOnboardingKeysResponse)]
#[error(mogh_error::Error)]
pub struct ListOnboardingKeys {
  /// Only list entries whose name contains every term as a
  /// case insensitive substring. Empty: no name filter.
  /// At most 10 terms of at most 256 characters each: more is a
  /// 400.
  #[serde(default)]
  pub terms: Vec<String>,
  /// Only list the onboarding keys giving at least one of these
  /// groups. Empty: no group filter. At most 100 groups of at most
  /// 256 characters each: more is a 400.
  #[serde(default)]
  pub groups: Vec<String>,
  /// Paginate, with `limit` items per page. Default: `30`.
  /// An explicit `0` disables pagination, returning all items.
  pub limit: Option<u32>,
  /// The zero-indexed page to fetch. Default: `0` (the first page).
  pub page: Option<u32>,
  /// Sort the results by this column, so ordering stays accurate
  /// across pages. Default: [OnboardingKeySortBy::Name].
  #[serde(default)]
  pub sort_by: OnboardingKeySortBy,
  /// Sort descending (`true`) or ascending (`false`).
  /// Default: the sort column's natural direction
  /// (see [OnboardingKeySortBy]).
  pub sort_desc: Option<bool>,
}

/// Response for [ListOnboardingKeys].
#[typeshare]
pub type ListOnboardingKeysResponse = Vec<OnboardingKeyRecord>;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/read/GetOnboardingKey",
  description = "Get an onboarding key by id.",
  request_body(content = GetOnboardingKey),
  responses(
    (status = 200, description = "The onboarding key", body = GetOnboardingKeyResponse),
    (status = 403, description = "Needs onboarding_key:list on the key", body = mogh_error::Serror),
    (status = 404, description = "Failed to find onboarding key with given id", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror),
  ),
)]
pub fn get_onboarding_key() {}

/// Get an onboarding key by id. Needs `onboarding_key:list` on the
/// key (within the caller's managed groups), which every
/// `onboarding_key` capability implies. The public key comes only
/// with `onboarding_key:read` on it: cleared otherwise.
/// Response: [OnboardingKeyRecord].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaReadRequest)]
#[response(GetOnboardingKeyResponse)]
#[error(mogh_error::Error)]
pub struct GetOnboardingKey {
  /// The onboarding key id
  pub id: OnboardingKeyId,
}

/// Response for [GetOnboardingKey].
#[typeshare]
pub type GetOnboardingKeyResponse = OnboardingKeyRecord;
