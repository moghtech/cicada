use serde::{Deserialize, Serialize};
use typeshare::typeshare;

/// The id of a token issuer trusted for workload identity, as
/// stored on the database. The issuers are managed, and listed,
/// over the auth api (`/auth/manage/ListTrustedIssuers`, whose
/// items carry the auth server's own `id`); this one names the
/// stored issuer in the audit log, and [TrustedIssuerRecord] joins
/// the two.
#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TrustedIssuerId(pub String);

crate::resource_id!(TrustedIssuerId, "issuer");

/// A trusted issuer stored on the database, as Cicada records it:
/// the audit log names the issuer by `id`, the auth api by
/// `issuer_id`. The configuration lives on the auth api.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TrustedIssuerRecord {
  /// The unique trusted issuer id
  pub id: TrustedIssuerId,
  /// The id of the issuer on the auth api (`TrustedIssuer.id`),
  /// the one stored on the users of its rules.
  pub issuer_id: String,
  /// The display name.
  pub name: String,
  /// Whether the issuer's workloads can exchange tokens.
  pub enabled: bool,
}
