use mogh_auth_client::config::TrustedIssuer;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::entities::{
  Iso8601Timestamp, encryption_key::EncryptionKeyId,
  onboarding_key::OnboardingKeyId,
};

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
/// `issuer_id`, and the configuration is the auth api's.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TrustedIssuerRecord {
  /// The unique trusted issuer id
  pub id: TrustedIssuerId,
  /// The id of the issuer on the auth api (`TrustedIssuer.id`),
  /// the one stored on the users of its rules.
  pub issuer_id: String,
  /// The issuer as the auth api holds it: name, status, url, keys,
  /// audiences and rules. The reviewer credential of a TokenReview
  /// issuer is blanked: `secret_set` says whether one is stored.
  pub issuer: TrustedIssuer,
  /// Whether a reviewer credential is stored (encrypted) for the
  /// issuer.
  #[serde(default)]
  pub secret_set: bool,
  /// The encryption key the stored reviewer credential rests
  /// under, if one is stored.
  #[serde(default)]
  pub encryption_key: Option<EncryptionKeyId>,
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

/// One rule of a trusted issuer, by id and name: what a client
/// binding an onboarding key to it needs to know, and nothing else
/// of the issuer's configuration (which admins list with
/// [ListTrustedIssuers](crate::api::read::ListTrustedIssuers)).
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct TrustedIssuerRuleItem {
  /// The issuer's id on the auth api (the Core config's `id`, or a
  /// stored issuer's `issuer_id`): what an onboarding key's
  /// `issuer_id` names.
  pub issuer_id: String,
  /// The issuer's display name.
  pub issuer_name: String,
  /// Whether the issuer takes tokens.
  pub issuer_enabled: bool,
  /// The rule's id: what an onboarding key's `rule_id` names.
  pub rule_id: String,
  /// The rule's display name.
  pub rule_name: String,
  /// Whether the rule takes tokens.
  pub rule_enabled: bool,
  /// Whether an onboarding key is bound to the rule. A rule binds
  /// one key at most, so a bound rule is taken.
  #[serde(default)]
  pub bound: bool,
  /// The onboarding key bound to the rule, when the client sees it
  /// (its onboarding key capabilities reach the key's groups). Null
  /// for a rule bound to a key outside them, which `bound` still
  /// tells.
  #[serde(default)]
  pub onboarding_key_id: Option<OnboardingKeyId>,
  /// That key's name, on the same terms.
  #[serde(default)]
  pub onboarding_key_name: Option<String>,
}
