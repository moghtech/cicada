use serde::{Deserialize, Serialize};
use typeshare::typeshare;

/// The id of a token issuer trusted for workload identity, as
/// stored on the database. There is no Cicada entity behind it:
/// the issuers are managed, and listed, over the auth api
/// (`/auth/manage/ListTrustedIssuers`, whose items carry the auth
/// server's own `id`). This one names the stored issuer in the
/// audit log.
#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TrustedIssuerId(pub String);

crate::resource_id!(TrustedIssuerId, "issuer");
