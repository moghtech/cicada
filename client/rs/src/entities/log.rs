use serde::{Deserialize, Serialize};
use strum::{AsRefStr, Display, EnumString};
use typeshare::typeshare;

use crate::entities::{
  ClientType, Iso8601Timestamp, U64, typeid::ResourceId,
};

/// The audit trail: who (the authenticated user / device) and from
/// which ip, when, and what (the request method and the resource
/// it addressed).
/// Every write api request is recorded; read requests are recorded
/// when they can return sensitive content (decrypted secret
/// values, file / checkpoint contents). Metadata reads (lists,
/// info lookups, version, counts, search) and folder reads are
/// not recorded. Node reads target the individual node, however the
/// request referenced it (id, inode, parent + name, or path), and
/// carry the owning filesystem on the target; interpolated file
/// reads also carry the environments interpolated in. Requests
/// addressing several resources (batch deletes) produce one record per
/// resource, so filtering by a target surfaces every operation
/// that touched it. Repeated successful reads of the same resource
/// by the same client from the same ip within a dedupe window
/// collapse into one record with an incremented `count`.
/// `created_at` is the first read in the window, `updated_at` the
/// latest.
///
/// Logins are recorded too, as `Login` operations: the user who
/// logged in is the actor, and the login provider or trusted
/// issuer they came through the target (by id for a stored one,
/// by name for one from the Core config; a local login has no
/// target). Every login is its own record.
///
/// Records never store request payloads: secret values and file
/// contents stay out of the audit logs.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct LogRecord {
  /// The unique log id
  pub id: LogId,
  /// The operation class: Read, the kind of write
  /// (Create / Update / Archive / Delete), or Login.
  pub operation: LogOperation,
  /// The request method, eg. `CreateSecret`.
  pub method: String,
  /// The authenticated client which made the request.
  pub actor: LogActor,
  /// The client ip the request came from: the socket peer, or the
  /// forwarded client address when the peer is one of Core's
  /// `trusted_proxies` (the same ip the source ip whitelists
  /// check). Device websocket requests carry the ip the connection
  /// was opened from.
  pub ip: String,
  /// The resource the request addressed, if it addressed one.
  pub target: Option<LogTarget>,
  /// The error message when the request failed. Null for
  /// successful requests.
  pub error: Option<String>,
  /// When the credential this Login row issued expires: the
  /// session jwt's ttl, or a workload exchange's rule ttl capped
  /// at it. Stamped at grant time, so a later rule edit does not
  /// move it. Null on every other operation (and on Login rows
  /// recorded before the column existed).
  #[cfg_attr(feature = "utoipa", schema(value_type = Option<String>))]
  pub login_expires_at: Option<Iso8601Timestamp>,
  /// The number of identical requests this record covers.
  /// Successful reads of the same resource by the same client
  /// from the same ip within the dedupe window increment the count
  /// on one record instead of recording a row each; writes and
  /// failed requests always record one row per request (count
  /// stays 1).
  pub count: U64,
  // ===============
  // = TIMESTAMPS =
  // ===============
  /// Created at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub created_at: Iso8601Timestamp,
  /// Updated at as ISO8601 timestamp.
  #[cfg_attr(feature = "utoipa", schema(value_type = String))]
  pub updated_at: Iso8601Timestamp,
}

#[typeshare(serialized_as = "string")]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct LogId(pub String);

crate::resource_id!(LogId, "log");

/// The audited operation classes.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum LogOperation {
  /// A `/read` api request.
  Read,
  /// A request creating a resource (Create*, CopyNode).
  Create,
  /// A request mutating an existing resource: updates, moves,
  /// restores, rotations, refreshes, initializations, tests.
  Update,
  /// A delete request that archived an active resource — the
  /// first stage of the two-stage delete for archivable kinds
  /// (filesystems, nodes, secrets, providers, encryption keys).
  Archive,
  /// A request removing a resource permanently.
  Delete,
  /// A login: the actor was authenticated and got a session or
  /// token — a password login (once its second factor is
  /// complete), a login through a provider, or a token exchange, a
  /// user's or a workload's. Targets the login provider or trusted
  /// issuer it came through, if any.
  Login,
}

/// The authenticated client which made an audited request. The
/// name is a snapshot from request time, so records outlive the
/// actor (and survive renames) without a foreign key.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct LogActor {
  /// The kind of client: User / Device / OnboardingKey /
  /// RecoveryKey, or System for Core's own work outside any
  /// request (the startup sync of the workload users).
  pub kind: ClientType,
  /// The client id (a user / device / onboarding key id). The nil
  /// id (`system_000…`) for System.
  pub id: String,
  /// The username / device name / onboarding key name at request
  /// time. `Core` for System.
  pub name: String,
}

/// The resource an audited request addressed. At least one of
/// `id` / `name` is set: requests referencing a resource by id
/// carry the id, requests referencing one by name carry the name.
/// Successful creates carry both — the created id is lifted from
/// the response. Node
/// targets also carry their owning filesystem, which the ListLogs
/// `targets` filter matches — filtering by a filesystem surfaces
/// all activity on its nodes — and, for interpolated file reads,
/// the environments whose secrets were interpolated into the
/// contents (the `targets` filter matches those too).
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct LogTarget {
  /// The kind of resource.
  pub kind: LogTargetKind,
  /// The resource id, when the request referenced it by id.
  pub id: Option<String>,
  /// The resource name, when the request referenced it by name.
  /// A name over 1024 bytes is stored cut, marked with `…` plus a
  /// short hash of the full name, so distinct long names stay
  /// distinct.
  pub name: Option<String>,
  /// The owning filesystem, for node targets.
  pub filesystem: Option<crate::entities::filesystem::FilesystemId>,
  /// The environments the record concerns: on a secret target,
  /// the environment the secret belongs to; on an interpolated
  /// file read, the environments interpolated into the contents,
  /// the ancestors they inherit included (root first), in the
  /// order the read applied them (later environments win on name
  /// collisions); on an environment export (not `local_only`) or
  /// Vault map read, the ancestors the environment inherits. A
  /// plain file read, or any other target, carries none. The
  /// ListLogs `targets` filter matches them, so an environment's
  /// trail includes its secrets' requests, the file reads
  /// interpolated with it and its descendants' inheriting reads.
  pub environments: Vec<LogEnvironment>,
}

/// An environment a record concerns (a secret's, one a file read
/// interpolated, or an ancestor a read inherited from), see
/// [LogTarget::environments]. The request's reference (id or
/// path) is resolved at record time: the name is the path it
/// resolved to (a snapshot: records outlive the environment and
/// survive renames), and the id is missing when no active
/// environment matched — the name is then the reference as the
/// request gave it, surrounding `/` dropped. A non admin request
/// naming such a reference fails with the attempt recorded, an
/// admin's skips it.
#[typeshare]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub struct LogEnvironment {
  /// The environment id, when an active environment matched the
  /// reference.
  pub id: Option<crate::entities::environment::EnvironmentId>,
  /// The environment path at record time, or the reference as the
  /// request gave it when nothing matched.
  pub name: String,
}

/// The kinds of resources an audited request can address.
#[typeshare]
#[derive(
  Debug,
  Clone,
  Copy,
  PartialEq,
  Eq,
  Hash,
  Serialize,
  Deserialize,
  Display,
  EnumString,
  AsRefStr,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum LogTargetKind {
  Filesystem,
  Node,
  Secret,
  Environment,
  SecretProvider,
  SecretMapping,
  FilesystemProvider,
  KeyProvider,
  LoginProvider,
  TrustedIssuer,
  EncryptionKey,
  Checkpoint,
  Policy,
  User,
  Device,
  OnboardingKey,
  RecoveryKey,
  ApiKey,
  ApiToken,
  SigningKey,
}

impl LogTargetKind {
  /// The [ResourceId::PREFIX] for ids of this kind.
  pub fn id_prefix(self) -> Option<&'static str> {
    use crate::entities::{
      api_key::ApiKeyId, api_token::ApiTokenId,
      checkpoint::CheckpointId, device::DeviceId,
      encryption_key::EncryptionKeyId, environment::EnvironmentId,
      filesystem::FilesystemId,
      filesystem_provider::FilesystemProviderId,
      key_provider::KeyProviderId, login_provider::LoginProviderId,
      node::NodeId, onboarding_key::OnboardingKeyId,
      policy::PolicyId, recovery_key::RecoveryKeyId,
      secret::SecretId, secret_mapping::SecretMappingId,
      secret_provider::SecretProviderId, signing_key::SigningKeyId,
      trusted_issuer::TrustedIssuerId, user::UserId,
    };
    match self {
      LogTargetKind::Filesystem => Some(FilesystemId::PREFIX),
      LogTargetKind::Node => Some(NodeId::PREFIX),
      LogTargetKind::Secret => Some(SecretId::PREFIX),
      LogTargetKind::Environment => Some(EnvironmentId::PREFIX),
      LogTargetKind::SecretProvider => Some(SecretProviderId::PREFIX),
      LogTargetKind::SecretMapping => Some(SecretMappingId::PREFIX),
      LogTargetKind::FilesystemProvider => {
        Some(FilesystemProviderId::PREFIX)
      }
      LogTargetKind::KeyProvider => Some(KeyProviderId::PREFIX),
      LogTargetKind::LoginProvider => Some(LoginProviderId::PREFIX),
      LogTargetKind::TrustedIssuer => Some(TrustedIssuerId::PREFIX),
      LogTargetKind::EncryptionKey => Some(EncryptionKeyId::PREFIX),
      LogTargetKind::Checkpoint => Some(CheckpointId::PREFIX),
      LogTargetKind::Policy => Some(PolicyId::PREFIX),
      LogTargetKind::User => Some(UserId::PREFIX),
      LogTargetKind::Device => Some(DeviceId::PREFIX),
      LogTargetKind::OnboardingKey => Some(OnboardingKeyId::PREFIX),
      LogTargetKind::RecoveryKey => Some(RecoveryKeyId::PREFIX),
      LogTargetKind::ApiKey => Some(ApiKeyId::PREFIX),
      LogTargetKind::ApiToken => Some(ApiTokenId::PREFIX),
      LogTargetKind::SigningKey => Some(SigningKeyId::PREFIX),
    }
  }
}

/// The [ResourceId::PREFIX] for actor ids of the given client type.
pub fn actor_id_prefix(kind: ClientType) -> &'static str {
  use crate::entities::{
    device::DeviceId, onboarding_key::OnboardingKeyId,
    recovery_key::RecoveryKeyId, user::UserId,
  };
  match kind {
    ClientType::User => UserId::PREFIX,
    ClientType::Device => DeviceId::PREFIX,
    ClientType::OnboardingKey => OnboardingKeyId::PREFIX,
    ClientType::RecoveryKey => RecoveryKeyId::PREFIX,
    // Core's own records: the nil id, `system_000…`.
    ClientType::System => "system",
  }
}

/// The sortable [crate::api::read::ListLogs] columns. The
/// serialized variant names double as the UI table's column ids.
#[typeshare]
#[derive(
  Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize,
)]
#[cfg_attr(feature = "utoipa", derive(utoipa::ToSchema))]
pub enum LogSortBy {
  /// Sort by record time, most recent first. Default.
  #[default]
  CreatedAt,
  /// Sort by api method, A to Z.
  Method,
}
