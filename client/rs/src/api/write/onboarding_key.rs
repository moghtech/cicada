use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use typeshare::typeshare;

use crate::{
  api::write::CicadaWriteRequest,
  entities::{
    U64,
    onboarding_key::{OnboardingKeyId, OnboardingKeyRecord},
  },
};

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/CreateOnboardingKey",
  description = "Create a new onboarding key",
  request_body(content = CreateOnboardingKey),
  responses(
    (status = 200, description = "The created onboarding key", body = CreateOnboardingKeyResponse),
    (status = 400, description = "A chosen private key that is neither PKCS#8 nor exactly 32 raw bytes, or reads as a key file's path; an invalid name, expiry, whitelist or key max age", body = mogh_error::Serror),
    (status = 403, description = "Needs onboarding_key:create on the key's groups", body = mogh_error::Serror),
    (status = 409, description = "The rule has a key already", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn create_onboarding_key() {}

/// Create an onboarding key. Needs `onboarding_key:create` on the
/// key's groups (within the caller's managed groups), which must
/// grant the devices it onboards nothing the caller does not hold.
/// Response: [CreateOnboardingKeyResponse].
///
/// From a session, a login within `reauthentication_window_seconds`
/// is needed (403 "Reauthentication required" otherwise): the key
/// outlives the session. An api key, its tokens and a signing key
/// pass.
#[typeshare]
#[derive(Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(CreateOnboardingKeyResponse)]
#[error(mogh_error::Error)]
pub struct CreateOnboardingKey {
  /// The name of the onboarding key. Stored trimmed; empty or over
  /// 255 bytes is refused (400 Bad Request).
  pub name: String,
  /// Optionally specify an existing private key, otherwise Core
  /// generates a fresh one. Only an Ed25519 private key as PKCS#8
  /// (PEM or base64 DER) or exactly 32 raw bytes (used as the seed
  /// itself) is taken: a shorter value (a guessable seed once zero
  /// padded), a longer one that is no PKCS#8 key, or one that reads
  /// as a key file's path is refused (400 Bad Request), never
  /// repeating the value. This key is not stored directly, only
  /// the public key, with the fingerprint of the ML-DSA-65 key
  /// derived from it: the key is enrolled from its creation, and
  /// takes onboarding requests signed with both keys (as Periphery
  /// and `cicada_loader` sign them).
  pub private_key: Option<String>,
  /// Whether onboarding key is enabled. Default: true
  #[serde(default = "default_enabled")]
  pub enabled: bool,
  /// Expiry timestamp in unix milliseconds.
  /// Passing 0 or ommiting means no expiry.
  /// A value outside the representable timestamp range is a 400,
  /// never a key that silently never expires.
  #[serde(default)]
  pub expires: U64,
  /// Devices which onboard using this key get this
  /// `key_max_age_secs`: 0 (their keys never expire, the default)
  /// or at least 3600.
  #[serde(default)]
  pub device_key_max_age_secs: U64,
  /// Devices which onboard using this key get this
  /// `delete_after_disconnect_secs`, see
  /// [DeviceRecord::delete_after_disconnect_secs](crate::entities::device::DeviceRecord::delete_after_disconnect_secs):
  /// 0 (they are kept, the default) or at least 600.
  #[serde(default)]
  pub device_delete_after_disconnect_secs: U64,
  /// With `rule_id`: the id of the trusted issuer the rule belongs
  /// to. Optional: left out, it is taken from the rule (rule ids are
  /// generated, so one is on a single issuer; the response carries
  /// it). An `issuer_id` without a `rule_id` is a 400.
  #[serde(default)]
  pub issuer_id: Option<String>,
  /// Bind the key to a trusted issuer rule instead of a key pair:
  /// the id of the rule (`issuer_id` optional). Devices then
  /// onboard by presenting a platform token the rule accepts (a
  /// Kubernetes service account token, say) as `Authorization:
  /// Bearer` with `X-API-TYPE: OnboardingKey`, and the response
  /// carries no private key. The rule has to exist (400), one key
  /// per rule (409), and no `private_key` with it (400).
  #[serde(default)]
  pub rule_id: Option<String>,
  /// Devices which onboard using this key will automatically
  /// get these groups. Stored trimmed, without empty or repeated
  /// groups.
  pub groups: Option<Vec<String>>,
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which requests presenting this key are accepted.
  /// Empty / absent means all ips allowed.
  pub cidr_whitelist: Option<Vec<String>>,
}

crate::redact::debug_redacting!(CreateOnboardingKey {
  name,
  private_key: secret,
  enabled,
  expires,
  device_key_max_age_secs,
  device_delete_after_disconnect_secs,
  issuer_id,
  rule_id,
  groups,
  cidr_whitelist,
});

fn default_enabled() -> bool {
  true
}

/// Response for [CreateOnboardingKey].
#[typeshare]
#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct CreateOnboardingKeyResponse {
  /// The private key (Ed25519): the generated `O_..._O` key, used
  /// as the key itself, or the pre existing private key as it was
  /// passed.
  pub private_key: String,
  /// The created onboarding key record
  pub created: OnboardingKeyRecord,
}

crate::redact::debug_redacting!(CreateOnboardingKeyResponse {
  private_key: secret,
  created,
});

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/UpdateOnboardingKey",
  description = "Update an onboarding key",
  request_body(content = UpdateOnboardingKey),
  responses(
    (status = 200, description = "The updated onboarding key", body = UpdateOnboardingKeyResponse),
    (status = 400, description = "An invalid public key, post-quantum fingerprint, whitelist entry or rule, a key without its fingerprint where Core takes enrolled keys only (signed_request_post_quantum_signatures = required), or a field a key pair does not take", body = mogh_error::Serror),
    (status = 403, description = "Needs onboarding_key:update on the key, whose groups grant nothing the caller lacks", body = mogh_error::Serror),
    (status = 409, description = "The public key is in use by another credential, or is the key's own given with another post-quantum fingerprint than the one it is enrolled with", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn update_onboarding_key() {}

/// Update an onboarding key. Needs `onboarding_key:update` on the
/// key (within the caller's managed groups), before and after. The
/// groups it gains must grant nothing the caller does not hold. A
/// new `public_key` or binding hands over everything the key's
/// groups grant, so all of them must then grant nothing the caller
/// does not hold.
/// Response: [UpdateOnboardingKeyResponse].
///
/// A new `public_key` needs, from a session, a login within
/// `reauthentication_window_seconds` (403 "Reauthentication
/// required" otherwise), like the create; an api key, its tokens
/// and a signing key pass.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(UpdateOnboardingKeyResponse)]
#[error(mogh_error::Error)]
pub struct UpdateOnboardingKey {
  /// The onboarding_key ID
  pub id: OnboardingKeyId,
  /// The name of the onboarding key, under [CreateOnboardingKey]'s
  /// rule.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub name: Option<String>,
  /// The onboarding key public key: an Ed25519 key, PEM or base64
  /// spki der, optionally followed by the fingerprint of its
  /// ML-DSA-65 key (`<public key>.<fingerprint>`, which enrolls it);
  /// 400 otherwise. The key the onboarding key has keeps its
  /// fingerprint when given without one; given with another one it
  /// is refused (409): set another key first, then this one again.
  /// A key another credential holds is a conflict (409).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub public_key: Option<String>,
  /// Whether the onboarding key is enabled / can onboard.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub enabled: Option<bool>,
  /// Devices which onboard using this key will automatically
  /// get these groups, normalized like [CreateOnboardingKey]'s.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub groups: Option<Vec<String>>,
  /// Source ip whitelist: CIDR ranges (`10.0.0.0/8`) or bare ips
  /// from which requests presenting this key are accepted.
  /// Empty means all ips allowed. Invalid entries are refused
  /// (400 Bad Request).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub cidr_whitelist: Option<Vec<String>>,
  /// Devices which onboard using this key from now on get this
  /// `key_max_age_secs`: 0 (never expires) or at least 3600.
  /// Devices already onboarded keep theirs.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub device_key_max_age_secs: Option<U64>,
  /// Devices which onboard using this key from now on get this
  /// `delete_after_disconnect_secs`: 0 (kept) or at least 600.
  /// Devices already onboarded keep theirs.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub device_delete_after_disconnect_secs: Option<U64>,
  /// For a key bound to a trusted issuer rule: the issuer of the
  /// rule it moves to (optional with `rule_id`, which names its
  /// issuer), or another issuer holding the rule kept. Has to exist
  /// (400). Refused on a key pair (400). Like a new public key,
  /// needs a recent login from a session.
  #[serde(skip_serializing_if = "Option::is_none")]
  pub issuer_id: Option<String>,
  /// For a key bound to a trusted issuer rule: the rule it moves
  /// to, which has to exist (400); its issuer is taken from it
  /// unless `issuer_id` is given. Refused on a key pair (400).
  #[serde(skip_serializing_if = "Option::is_none")]
  pub rule_id: Option<String>,
}

/// Response for [UpdateOnboardingKey].
#[typeshare]
pub type UpdateOnboardingKeyResponse = OnboardingKeyRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/DeleteOnboardingKey",
  description = "Delete an onboarding key",
  request_body(content = DeleteOnboardingKey),
  responses(
    (status = 200, description = "The deleted onboarding key", body = DeleteOnboardingKeyResponse),
    (status = 403, description = "Needs onboarding_key:delete on the key", body = mogh_error::Serror),
    (status = 404, description = "OnboardingKey not found", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn delete_onboarding_key() {}

/// Delete an onboarding key. Needs `onboarding_key:delete` on the
/// key (within the caller's managed groups).
/// Response: [DeleteOnboardingKeyResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(DeleteOnboardingKeyResponse)]
#[error(mogh_error::Error)]
pub struct DeleteOnboardingKey {
  /// The onboarding_key ID
  pub id: OnboardingKeyId,
}

/// Response for [DeleteOnboardingKey].
#[typeshare]
pub type DeleteOnboardingKeyResponse = OnboardingKeyRecord;

//

#[cfg(feature = "utoipa")]
#[utoipa::path(
  post,
  path = "/write/BatchDeleteOnboardingKeys",
  description = "Batch delete onboarding keys",
  request_body(content = BatchDeleteOnboardingKeys),
  responses(
    (status = 200, description = "The deleted onboarding keys", body = [OnboardingKeyRecord]),
    (status = 403, description = "Needs onboarding_key:delete", body = mogh_error::Serror),
    (status = 500, description = "Request failed", body = mogh_error::Serror)
  ),
)]
pub fn batch_delete_onboarding_keys() {}

/// Batch delete onboarding keys. Needs `onboarding_key:delete`: the
/// keys outside the caller's managed groups are left out.
/// Response: [BatchDeleteOnboardingKeysResponse].
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize, Resolve)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
#[empty_traits(CicadaWriteRequest)]
#[response(BatchDeleteOnboardingKeysResponse)]
#[error(mogh_error::Error)]
pub struct BatchDeleteOnboardingKeys {
  /// The onboarding key IDs
  pub ids: Vec<OnboardingKeyId>,
}

/// Response for [BatchDeleteOnboardingKeys].
#[typeshare]
pub type BatchDeleteOnboardingKeysResponse = Vec<OnboardingKeyRecord>;
