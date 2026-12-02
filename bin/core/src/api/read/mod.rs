use axum::{Extension, Router, extract::Path, routing::post};
use cicada_client::api::read::*;
use mogh_auth_server::request_ip::RequestIp;
use mogh_error::{Json, Response, Variant, variant_request};
use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use strum::{Display, EnumDiscriminants, EnumIter};
use tracing::Instrument as _;
use typeshare::typeshare;
use ulid::Ulid;

use cicada_client::entities::{
  capability::Capability,
  log::{LogOperation, LogTargetKind},
  typeid::ResourceId,
};
use mogh_error::{AddStatusCodeError as _, StatusCode};

use crate::config::{core_config, core_id};
use crate::{
  audit::{self, AuditTarget, NodeLocator},
  auth::{
    middleware::{Client, DeviceSession},
    token::TokenSession,
  },
  db::{
    query::user::get_user,
    sql::{
      check_group_filter, check_search_term, check_search_terms,
    },
  },
  permission::Access,
};

pub mod access;
pub mod api_key;
pub mod api_token;
pub mod archive;
pub mod checkpoint;
pub mod counts;
pub mod device;
pub mod encryption_key;
pub mod environment;
pub mod filesystem;
pub mod group;
pub mod health;
pub mod log;
pub mod login_provider;
pub mod node;
pub mod onboarding_key;
pub mod policy;
pub mod provider;
pub mod recovery_key;
pub mod role;
pub mod search;
pub mod secret;
pub mod secret_mapping;
pub mod signing_key;
pub mod trusted_issuer;
pub mod user;

/// The read suites run from `crate::db::tests`' full_db_suite.
#[cfg(test)]
pub(crate) mod suites;

pub struct ReadArgs {
  pub(crate) client: Client,
  /// The token session when the request authenticated with a
  /// short lived api token ([GetApiTokenInfo] reads it).
  pub(crate) token: Option<TokenSession>,
  /// The key a device request was signed with (the http signature,
  /// or the websocket session's key for tunneled requests), see
  /// [GetDevicePublicKeyInfo].
  pub(crate) device_key: Option<DeviceSession>,
  /// The node a FindNode / FindNodeWithPath read found, set by its
  /// resolver for the read's audit record, which then has nothing
  /// to look up again ([audit::FoundNode]).
  pub(crate) found_node: std::sync::OnceLock<audit::FoundNode>,
}

/// A record whose connection config takes its `:read` capability:
/// the providers (endpoints, credential ids, token and certificate
/// paths) and the encryption keys (key locations). Any capability
/// on one lists it (its `:list`, implied by the others), redacted
/// to the record's own `redact_config`, next to its fields in
/// cicada_client. Every surface serving these records (their List /
/// Get reads, Search, the writes' answers) applies it through
/// [redact_unread] / [served_record], so the tier is decided in one
/// place and a new kind or surface takes it by implementing this.
pub(crate) trait ConfigRecord {
  type Id: ResourceId;
  /// The capability listing the record.
  const LIST: Capability;
  /// The capability its full record needs.
  const READ: Capability;
  fn id(&self) -> &Self::Id;
  /// Strips the connection config, keeping the identity and status
  /// the UI resolves references and renders selectors with.
  fn redact(&mut self);
  /// Whether the record is archived (the archive's: `:read` only).
  fn archived(&self) -> bool;
}

macro_rules! config_record {
  ($($record:ty => $id:ty, $list:ident, $read:ident);* $(;)?) => {$(
    impl ConfigRecord for $record {
      type Id = $id;
      const LIST: Capability = Capability::$list;
      const READ: Capability = Capability::$read;
      fn id(&self) -> &$id {
        &self.id
      }
      fn redact(&mut self) {
        self.redact_config()
      }
      fn archived(&self) -> bool {
        self.archived.is_some()
      }
    }
  )*};
}

config_record!(
  cicada_client::entities::provider::ProviderRecord =>
    cicada_client::entities::provider::ProviderId,
    ProviderList,
    ProviderRead;
  cicada_client::entities::encryption_key::EncryptionKeyEntity =>
    cicada_client::entities::encryption_key::EncryptionKeyId,
    EncryptionKeyList,
    EncryptionKeyRead;
);

/// A principal record whose keys take its `:read` capability: the
/// devices (their public keys; the recovery keys are a read of
/// their own) and the onboarding keys (their public key). Any
/// capability of the area lists it (its `:list`, implied by the
/// others), redacted to the record's own `redact_keys`, next to its
/// fields in cicada_client. Every surface serving these records
/// (their List / Get reads, Search, the writes' answers) applies it
/// through [redact_unreached], so the tier is decided in one place.
pub(crate) trait PrincipalRecord {
  /// The capability its keys need.
  const READ: Capability;
  /// The groups the capability has to reach.
  fn groups(&self) -> &[String];
  /// Strips the keys, keeping what the list shows.
  fn redact_keys(&mut self);
}

macro_rules! principal_record {
  ($($record:ty => $read:ident);* $(;)?) => {$(
    impl PrincipalRecord for $record {
      const READ: Capability = Capability::$read;
      fn groups(&self) -> &[String] {
        &self.groups
      }
      fn redact_keys(&mut self) {
        self.redact_keys()
      }
    }
  )*};
}

principal_record!(
  cicada_client::entities::device::DeviceRecord => DeviceRead;
  cicada_client::entities::onboarding_key::OnboardingKeyRecord =>
    OnboardingKeyRead;
);

/// The redaction tier of [PrincipalRecord] records: whole where the
/// client's `:read` reaches the record's groups, its keys cleared
/// elsewhere.
pub(crate) fn redact_unreached<T: PrincipalRecord>(
  access: &Access,
  records: &mut [T],
) {
  for record in records {
    if !access.reaches(T::READ, record.groups()) {
      record.redact_keys();
    }
  }
}

/// The redaction tier of [ConfigRecord] records: whole where the
/// client holds their `:read`, redacted elsewhere.
pub(crate) fn redact_unread<T: ConfigRecord>(
  access: &Access,
  records: &mut [T],
) {
  for record in records {
    if !access.allows(T::READ, record.id()) {
      record.redact();
    }
  }
}

/// The Get of a [ConfigRecord] record. One the client does not
/// list is the 404 of a missing one (`missing` the lookup's own
/// message), so it cannot probe which ids exist, and so is an
/// archived one without its `:read` (the archive's). The rest is
/// served on the tier of [redact_unread].
pub(crate) fn served_record<T: ConfigRecord>(
  access: &Access,
  mut record: T,
  missing: &str,
) -> mogh_error::Result<T> {
  let visible = if record.archived() {
    access.allows(T::READ, record.id())
  } else {
    access.allows(T::LIST, record.id())
  };
  if !visible {
    return Err(
      mogh_error::anyhow::anyhow!("{missing}")
        .status_code(StatusCode::NOT_FOUND),
    );
  }
  redact_unread(access, std::slice::from_mut(&mut record));
  Ok(record)
}

/// The sort for a listing whose rows may be redacted: sorting by
/// the redacted column (`redacted`) would leak the hidden values'
/// relative order through the row order, so a client not reading
/// every record (`read` on everything) gets the default sort.
pub(crate) fn config_sort<T: Default + PartialEq + Copy>(
  access: &Access,
  read: Capability,
  by: T,
  redacted: T,
) -> T {
  if by == redacted && !access.everywhere(read) {
    T::default()
  } else {
    by
  }
}

#[typeshare]
#[derive(
  Debug, Clone, Serialize, Deserialize, Resolve, EnumDiscriminants,
)]
// EnumIter: the tests walk every method (the OpenAPI paths, the db
// tests' admin read gate suite).
#[strum_discriminants(
  name(ReadRequestMethod),
  derive(Display, EnumIter)
)]
#[args(ReadArgs)]
#[response(Response)]
#[error(mogh_error::Error)]
#[serde(tag = "type", content = "params")]
pub(crate) enum ReadRequest {
  GetVersion(GetVersion),
  GetCoreInfo(GetCoreInfo),
  GetUsername(GetUsername),
  Search(Search),
  GetCounts(GetCounts),
  GetHealth(GetHealth),
  ListArchive(ListArchive),

  // ==== GROUP ====
  ListGroups(ListGroups),

  // ==== USER ====
  ListUsers(ListUsers),
  GetUser(GetUser),
  ListGroupMembers(ListGroupMembers),

  // ==== DEVICE ====
  ListDevices(ListDevices),
  GetDevice(GetDevice),
  GetDevicePublicKeyInfo(GetDevicePublicKeyInfo),
  ListHookRuns(ListHookRuns),

  // ==== ONBOARDING KEY ====
  ListOnboardingKeys(ListOnboardingKeys),
  GetOnboardingKey(GetOnboardingKey),
  ListRecoveryKeys(ListRecoveryKeys),

  // ==== POLICY ====
  ListPolicies(ListPolicies),
  GetPolicy(GetPolicy),

  // ==== ROLE ====
  ListRoles(ListRoles),
  GetRole(GetRole),
  ListCapabilities(ListCapabilities),
  GetMyAccess(GetMyAccess),
  GetEffectiveAccess(GetEffectiveAccess),
  ExplainAccess(ExplainAccess),

  // ==== FILESYSTEM ====
  ListFilesystems(ListFilesystems),
  GetFilesystem(GetFilesystem),
  ListArchivedFilesystems(ListArchivedFilesystems),

  // ==== NODE ====
  ListNodes(ListNodes),
  GetNode(GetNode),
  GetNodeInfo(GetNodeInfo),
  FindNode(FindNode),
  FindNodeMetadata(FindNodeMetadata),
  FindNodeWithPath(FindNodeWithPath),
  FindNodeMetadataWithPath(FindNodeMetadataWithPath),
  GetFilesystemFiles(GetFilesystemFiles),
  ListArchivedNodes(ListArchivedNodes),

  // ==== CHECKPOINT ====
  ListCheckpoints(ListCheckpoints),
  GetCheckpoint(GetCheckpoint),
  GetCheckpointInfo(GetCheckpointInfo),

  // ==== ENVIRONMENT ====
  ListEnvironments(ListEnvironments),
  GetEnvironment(GetEnvironment),
  ListArchivedEnvironments(ListArchivedEnvironments),

  // ==== SECRET ====
  ListSecrets(ListSecrets),
  GetSecret(GetSecret),
  GetSecretInfo(GetSecretInfo),
  FindSecret(FindSecret),
  GetEnvironmentEnvFile(GetEnvironmentEnvFile),
  GetEnvironmentSecrets(GetEnvironmentSecrets),
  GetEnvironmentsFingerprint(GetEnvironmentsFingerprint),
  ListArchivedSecrets(ListArchivedSecrets),

  // ==== SECRET MAPPING ====
  ListSecretMappings(ListSecretMappings),
  GetSecretMapping(GetSecretMapping),

  // ==== PROVIDER ====
  ListProviders(ListProviders),
  ListArchivedProviders(ListArchivedProviders),
  GetProvider(GetProvider),

  // ==== LOGIN PROVIDER ====
  ListLoginProviders(ListLoginProviders),

  // ==== TRUSTED ISSUER ====
  ListTrustedIssuers(ListTrustedIssuers),
  ListTrustedIssuerRules(ListTrustedIssuerRules),

  // ==== ENCRYPTION KEY ====
  ListEncryptionKeys(ListEncryptionKeys),
  ListArchivedEncryptionKeys(ListArchivedEncryptionKeys),
  GetEncryptionKey(GetEncryptionKey),
  GetEncryptionKeyUsage(GetEncryptionKeyUsage),
  WrapKey(WrapKey),
  UnwrapKey(UnwrapKey),

  // ==== API KEY ====
  ListApiKeys(ListApiKeys),

  // ==== SIGNING KEY ====
  ListSigningKeys(ListSigningKeys),

  // ==== API TOKEN ====
  ListApiTokens(ListApiTokens),
  GetApiTokenInfo(GetApiTokenInfo),

  // ==== LOG ====
  ListLogs(ListLogs),
  GetActivity(GetActivity),
}

impl ReadRequest {
  /// The resources the request addresses, for the audit trail —
  /// None for reads that are not audited.
  ///
  /// Only reads that can return sensitive content — decrypted
  /// secret values, file contents, checkpoint contents — are
  /// recorded. Metadata reads (lists, info / config lookups,
  /// version, counts, search) fire on every page view and would
  /// drown the trail in noise; node reads that turn out to
  /// address a folder are dropped at record time for the same
  /// reason (only file reads return contents). Writes are all
  /// audited, see [WriteRequest::audit_targets](super::write).
  ///
  /// pub(crate) for `crate::db::tests`' audit_enrich_suite.
  pub(crate) fn audit_targets(&self) -> Option<Vec<AuditTarget>> {
    use LogTargetKind::*;
    use ReadRequest::*;
    let target = match self {
      // Metadata reads: names, ids, config — never secret values
      // or file contents. Not audited.
      GetVersion(_)
      | GetCoreInfo(_)
      | GetUsername(_)
      | ListGroupMembers(_)
      | Search(_)
      | GetCounts(_)
      | GetHealth(_)
      | ListArchive(_)
      | ListGroups(_)
      | ListUsers(_)
      | GetUser(_)
      | ListDevices(_)
      | GetDevice(_)
      | GetDevicePublicKeyInfo(_)
      | ListHookRuns(_)
      | ListOnboardingKeys(_)
      | GetOnboardingKey(_)
      | ListRecoveryKeys(_)
      | ListPolicies(_)
      | GetPolicy(_)
      | ListRoles(_)
      | GetRole(_)
      | ListCapabilities(_)
      | GetMyAccess(_)
      | GetEffectiveAccess(_)
      | ExplainAccess(_)
      | ListFilesystems(_)
      | GetFilesystem(_)
      | ListArchivedFilesystems(_)
      | ListNodes(_)
      // Reveals a file's size only (measured after interpolation
      // when asked), never its contents: the FUSE attribute reads
      // go through it precisely so they stay off the audit trail.
      | FindNodeMetadata(_)
      // The same by path: how a mount finds its `remote=` root, and
      // the application loader the file it follows.
      | FindNodeMetadataWithPath(_)
      // The same list info by id: the node links of the UI (audit
      // log targets, notifications) resolve through it.
      | GetNodeInfo(_)
      | ListArchivedNodes(_)
      | ListCheckpoints(_)
      | GetCheckpointInfo(_)
      | ListSecrets(_)
      | GetSecretInfo(_)
      | ListEnvironments(_)
      | GetEnvironment(_)
      | ListArchivedEnvironments(_)
      | ListArchivedSecrets(_)
      | ListSecretMappings(_)
      | GetSecretMapping(_)
      | ListProviders(_)
      | ListArchivedProviders(_)
      | GetProvider(_)
      | ListLoginProviders(_)
      | ListTrustedIssuers(_)
      | ListTrustedIssuerRules(_)
      | ListEncryptionKeys(_)
      | ListArchivedEncryptionKeys(_)
      | GetEncryptionKey(_)
      | GetEncryptionKeyUsage(_)
      | ListApiKeys(_)
      | ListSigningKeys(_)
      | ListApiTokens(_)
      | GetApiTokenInfo(_)
      | GetEnvironmentsFingerprint(_)
      | ListLogs(_)
      | GetActivity(_) => return None,

      // Content reads: the response carries decrypted secret
      // values or file / checkpoint contents.
      GetSecret(r) => AuditTarget::id(Secret, &r.id),
      // The environment exports carry every decrypted secret
      // value of every listed environment, and (unless
      // `local_only`) of the ancestors each inherits: one record
      // per environment, by id when the reference is one, by name
      // otherwise, recording the ancestors it read through.
      GetEnvironmentEnvFile(r) => {
        return Some(environment_targets(
          &r.environments,
          !r.local_only,
        ));
      }
      GetEnvironmentSecrets(r) => {
        return Some(environment_targets(
          &r.environments,
          !r.local_only,
        ));
      }
      // By name within an environment (referenced by id or name):
      // the secret target carries the environment, so the
      // environment's trail shows the read without a second row.
      FindSecret(r) => AuditTarget::name(Secret, &r.name)
        .map(|target| target.in_environment_ref(&r.environment)),
      // Node reads always target the individual node: indirect
      // references (inode / parent + name / path) are resolved to
      // the node row in the audit task, which also drops folder
      // reads (only file reads return contents). The owning
      // filesystem is filled in by enrichment, and interpolated
      // reads record the environments whose secrets went into the
      // contents (the locators carry theirs in the request).
      GetNode(r) => AuditTarget::id(Node, &r.id)
        .map(|t| t.interpolating(r.interpolated, &r.environments)),
      FindNode(r) => AuditTarget::node(NodeLocator::Find(r.clone())),
      FindNodeWithPath(r) => {
        AuditTarget::node(NodeLocator::Path(r.clone()))
      }
      // The folder export carries the raw contents of every file
      // under the requested folder: one record, targeting the
      // filesystem.
      GetFilesystemFiles(r) => {
        AuditTarget::id(Filesystem, &r.filesystem)
      }
      GetCheckpoint(r) => AuditTarget::id(Checkpoint, &r.id),
      // Any user granted a flagged key (by policy, or by a group of
      // its name) may call the kms api against it, so every call is
      // recorded against the key (refused ones too: dispatch
      // records the outcome after the resolver, its error
      // included), by id when the reference is one, by name
      // otherwise.
      WrapKey(r) => encryption_key_target(&r.key),
      UnwrapKey(r) => encryption_key_target(&r.key),
    };
    Some(target.into_iter().collect())
  }

  /// Refuses (400) a request whose input is past the bounds what
  /// serving it costs depends on, before it resolves (and so
  /// before anything about it is recorded): the List* reads'
  /// search `terms`, each one an `ILIKE` per row, the Search
  /// keyword, a trigram comparison per row (see
  /// [check_search_terms]), the group filters of the principal,
  /// policy and group listings ([check_group_filter]), and the
  /// environments a read names
  /// (see [check_environment_references]). Exhaustive on purpose,
  /// like [Self::audit_targets]: a new read taking such input must
  /// bound it here.
  ///
  /// pub(crate) for the read suites.
  pub(crate) fn check_bounds(&self) -> mogh_error::Result<()> {
    use ReadRequest::*;
    match self {
      Search(r) => check_search_term(
        "The Search keyword ('keyword')",
        &r.keyword,
      ),

      GetEnvironmentEnvFile(r) => {
        check_environment_references(&r.environments)?;
        check_secret_keys(&r.keys)
      }
      GetEnvironmentSecrets(r) => {
        check_environment_references(&r.environments)?;
        check_secret_keys(&r.keys)
      }
      GetEnvironmentsFingerprint(r) => {
        check_environment_references(&r.environments)?;
        check_secret_keys(&r.keys)
      }
      GetNode(r) => check_environment_references(&r.environments),
      FindNode(r) => check_environment_references(&r.environments),
      FindNodeMetadata(r) => {
        check_environment_references(&r.environments)
      }
      FindNodeWithPath(r) => {
        check_environment_references(&r.environments)
      }
      FindNodeMetadataWithPath(r) => {
        check_environment_references(&r.environments)
      }

      ListGroups(r) => {
        check_search_terms(&r.terms)?;
        check_group_filter("names", &r.names)
      }
      ListUsers(r) => {
        check_search_terms(&r.terms)?;
        check_group_filter("groups", &r.groups)
      }
      ListDevices(r) => {
        check_search_terms(&r.terms)?;
        check_group_filter("groups", &r.groups)
      }
      ListHookRuns(r) => check_search_terms(&r.terms),
      ListOnboardingKeys(r) => {
        check_search_terms(&r.terms)?;
        check_group_filter("groups", &r.groups)
      }
      ListPolicies(r) => {
        check_search_terms(&r.terms)?;
        check_group_filter("groups", &r.groups)
      }
      ListFilesystems(r) => check_search_terms(&r.terms),
      ListArchivedFilesystems(r) => check_search_terms(&r.terms),
      ListNodes(r) => check_search_terms(&r.terms),
      ListArchivedNodes(r) => check_search_terms(&r.terms),
      ListCheckpoints(r) => check_search_terms(&r.terms),
      ListEnvironments(r) => check_search_terms(&r.terms),
      ListArchivedEnvironments(r) => check_search_terms(&r.terms),
      ListSecrets(r) => check_search_terms(&r.terms),
      ListArchivedSecrets(r) => check_search_terms(&r.terms),
      ListSecretMappings(r) => check_search_terms(&r.terms),
      ListProviders(r) => check_search_terms(&r.terms),
      ListArchivedProviders(r) => check_search_terms(&r.terms),
      ListEncryptionKeys(r) => check_search_terms(&r.terms),
      ListArchivedEncryptionKeys(r) => check_search_terms(&r.terms),
      ListApiKeys(r) => check_search_terms(&r.terms),
      ListSigningKeys(r) => check_search_terms(&r.terms),
      ListApiTokens(r) => check_search_terms(&r.terms),
      ListLogs(r) => check_search_terms(&r.terms),

      // Nothing unbounded to search with.
      GetVersion(_)
      | GetCoreInfo(_)
      | GetUsername(_)
      | ListGroupMembers(_)
      | GetCounts(_)
      | GetHealth(_)
      | ListArchive(_)
      | GetUser(_)
      | GetDevice(_)
      | GetDevicePublicKeyInfo(_)
      | GetOnboardingKey(_)
      | ListRecoveryKeys(_)
      | GetPolicy(_)
      | ListRoles(_)
      | GetRole(_)
      | ListCapabilities(_)
      | GetMyAccess(_)
      | GetEffectiveAccess(_)
      | ExplainAccess(_)
      | GetFilesystem(_)
      | GetNodeInfo(_)
      | GetFilesystemFiles(_)
      | GetCheckpoint(_)
      | GetCheckpointInfo(_)
      | GetEnvironment(_)
      | GetSecret(_)
      | GetSecretInfo(_)
      | FindSecret(_)
      | GetSecretMapping(_)
      | GetProvider(_)
      | ListLoginProviders(_)
      | ListTrustedIssuers(_)
      | ListTrustedIssuerRules(_)
      | GetEncryptionKey(_)
      | GetEncryptionKeyUsage(_)
      | WrapKey(_)
      | UnwrapKey(_)
      | GetApiTokenInfo(_)
      | GetActivity(_) => Ok(()),
    }
  }

  /// The environment references of an environment export and
  /// whether it serves what they inherit, for its records should
  /// the export be refused on them (see [record_refused_export]).
  /// None for every other read.
  fn exported_environments(&self) -> Option<(Vec<String>, bool)> {
    match self {
      ReadRequest::GetEnvironmentEnvFile(r) => {
        Some((r.environments.clone(), !r.local_only))
      }
      ReadRequest::GetEnvironmentSecrets(r) => {
        Some((r.environments.clone(), !r.local_only))
      }
      _ => None,
    }
  }
}

/// The most environments a read names (the environment exports and
/// fingerprint, the interpolation of the node reads): each one is
/// resolved, permission checked, its secrets decrypted, and
/// recorded on its own audit record.
pub(crate) const MAX_REQUEST_ENVIRONMENTS: usize = 64;

/// The longest environment reference (an id, or a path) a read
/// takes, in bytes: as long as the Vault surface's whole path. A
/// refusal names the references it refused.
pub(crate) const MAX_ENVIRONMENT_REFERENCE_BYTES: usize = 4096;

/// Refuses (400) the environments a read names past
/// [MAX_REQUEST_ENVIRONMENTS] references or with one longer than
/// [MAX_ENVIRONMENT_REFERENCE_BYTES]: such a request once had the
/// audit task write a record per reference, each carrying the
/// refusal naming every reference. The error never repeats a
/// reference.
fn check_environment_references(
  references: &[String],
) -> mogh_error::Result<()> {
  use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};
  if references.len() > MAX_REQUEST_ENVIRONMENTS {
    return Err(
      anyhow!(
        "Too many environments: {}, at most \
        {MAX_REQUEST_ENVIRONMENTS}",
        references.len()
      )
      .status_code(axum::http::StatusCode::BAD_REQUEST),
    );
  }
  if references.iter().any(|reference| {
    reference.len() > MAX_ENVIRONMENT_REFERENCE_BYTES
  }) {
    return Err(
      anyhow!(
        "An environment reference is too long: at most \
        {MAX_ENVIRONMENT_REFERENCE_BYTES} bytes"
      )
      .status_code(axum::http::StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// The maximum number of secret names in the `keys` of an
/// environment export or of a fingerprint.
pub(crate) const MAX_REQUEST_KEYS: usize = 1024;

/// Refuses (400) the `keys` of an environment read with more than
/// [MAX_REQUEST_KEYS] names. A name that is longer than the name of
/// a secret is also a 400 ([crate::names::MAX_SECRET_NAME_BYTES]).
/// A name with a NUL character is a 400: the database cannot
/// compare such a name. The error does not contain a name.
fn check_secret_keys(keys: &[String]) -> mogh_error::Result<()> {
  use mogh_error::{AddStatusCodeError as _, anyhow::anyhow};
  if keys.len() > MAX_REQUEST_KEYS {
    return Err(
      anyhow!(
        "Too many keys: {}, at most {MAX_REQUEST_KEYS}",
        keys.len()
      )
      .status_code(axum::http::StatusCode::BAD_REQUEST),
    );
  }
  if keys
    .iter()
    .any(|key| key.len() > crate::names::MAX_SECRET_NAME_BYTES)
  {
    return Err(
      anyhow!(
        "A key is too long: at most {} bytes",
        crate::names::MAX_SECRET_NAME_BYTES
      )
      .status_code(axum::http::StatusCode::BAD_REQUEST),
    );
  }
  if keys.iter().any(|key| key.contains('\0')) {
    return Err(
      anyhow!("A key has a NUL character")
        .status_code(axum::http::StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// The records of an environment export refused on the
/// environments it named ([secret::EnvironmentRefusal]), one per
/// environment named like a served export's: a refused
/// environment's record carries the refusal of that environment
/// alone, the others' that another one was refused. A record never
/// carries the list of every refused reference (a request naming
/// many made up environments once had every one of its records
/// carry all of them).
fn record_refused_export(
  method: ReadRequestMethod,
  client: &Client,
  ip: std::net::IpAddr,
  references: &[String],
  inherits: bool,
  refusal: &secret::EnvironmentRefusal,
) {
  let (refused, others): (Vec<String>, Vec<String>) = references
    .iter()
    .cloned()
    .partition(|reference| refusal.refuses(reference));
  for (references, error) in [
    (refused, refusal.own_error()),
    (others, refusal.others_error()),
  ] {
    let targets = environment_targets(&references, inherits);
    if targets.is_empty() {
      continue;
    }
    audit::record(
      LogOperation::Read,
      method,
      client,
      ip,
      targets,
      Some(&error),
    );
  }
}

/// The audit target of a wrap / unwrap call: the encryption key,
/// by id when the reference is one, by name otherwise.
fn encryption_key_target(reference: &str) -> Option<AuditTarget> {
  use cicada_client::entities::encryption_key::EncryptionKeyId;
  AuditTarget::id(
    LogTargetKind::EncryptionKey,
    &EncryptionKeyId(reference.to_string()),
  )
  .or_else(|| {
    AuditTarget::name(LogTargetKind::EncryptionKey, reference)
  })
}

/// Audit targets for an environment export: one per listed
/// environment, by id when the reference is one, by name
/// otherwise, a repeated reference once. `inherits` (an export
/// without `local_only`, which serves the ancestors' secrets too)
/// records each environment's ancestors on its record, see
/// [AuditTarget::inheriting].
fn environment_targets(
  environments: &[String],
  inherits: bool,
) -> Vec<AuditTarget> {
  use cicada_client::entities::environment::EnvironmentId;
  let mut seen = std::collections::HashSet::new();
  environments
    .iter()
    .filter(|environment| seen.insert(environment.as_str()))
    .filter_map(|environment| {
      AuditTarget::id(
        LogTargetKind::Environment,
        &EnvironmentId(environment.clone()),
      )
      .or_else(|| {
        AuditTarget::name(LogTargetKind::Environment, environment)
      })
    })
    .map(|target| target.inheriting(inherits))
    .collect()
}

pub fn router() -> Router {
  Router::new()
    .route("/", post(handler))
    .route("/{variant}", post(variant_handler))
    // After authentication (an unauthenticated caller gets 401, not
    // 508): the Cicada provider hop count, in scope for the reads a
    // request resolves through Cicada providers.
    .layer(axum::middleware::from_fn(crate::clients::cicada::hops_layer))
    .layer(axum::middleware::from_fn(
      crate::auth::middleware::authenticate_request_with_tokens::<
        true,
      >,
    ))
}

async fn variant_handler(
  client: Extension<Client>,
  ip: RequestIp,
  token: Option<Extension<TokenSession>>,
  device_key: Option<Extension<DeviceSession>>,
  headers: axum::http::HeaderMap,
  Path(Variant { variant }): Path<Variant>,
  Json(params): Json<serde_json::Value>,
) -> mogh_error::Result<axum::response::Response> {
  let req: ReadRequest = variant_request(&variant, params)?;
  handler(client, ip, token, device_key, headers, Json(req)).await
}

async fn handler(
  Extension(client): Extension<Client>,
  RequestIp(ip): RequestIp,
  token: Option<Extension<TokenSession>>,
  device_key: Option<Extension<DeviceSession>>,
  headers: axum::http::HeaderMap,
  Json(request): Json<ReadRequest>,
) -> mogh_error::Result<axum::response::Response> {
  // A request carrying its caller's trace context runs under a
  // span joined to it, see [crate::api::request_span].
  let span = crate::api::request_span(
    crate::api::traceparent(&client, &headers),
    || {
      let method: ReadRequestMethod = (&request).into();
      info_span!(
        parent: None,
        "ReadRequest",
        %method,
        client = %client,
        requires = %request.requirement()
      )
    },
  );
  dispatch(
    request,
    client,
    ip,
    token.map(|Extension(token)| token),
    device_key.map(|Extension(device_key)| device_key),
  )
  .instrument(span)
  .await
  // A read failing on the Cicada provider hop limit answers 508,
  // like one arriving over it: the calling Core then knows the
  // failure is the chain's, not the remote store's, and does not
  // cache it.
  .map_err(|mut e| {
    if crate::clients::cicada::is_hop_limit(&e.error) {
      e.status = axum::http::StatusCode::LOOP_DETECTED;
    }
    e
  })
}

/// Transport-agnostic read dispatch: auditing and resolution for
/// one request on behalf of an authenticated client. The HTTP
/// handler and the device websocket both come through here.
pub(crate) async fn dispatch(
  request: ReadRequest,
  client: Client,
  ip: std::net::IpAddr,
  token: Option<TokenSession>,
  device_key: Option<DeviceSession>,
) -> mogh_error::Result<axum::response::Response> {
  // Onboarding / recovery keys can't be used to directly access
  // read api.
  client.not_onboarding_key()?;
  client.not_recovery_key()?;
  // Input past its bounds is refused before anything resolves or
  // is recorded.
  request.check_bounds()?;

  let req_id = Ulid::generate();
  let method: ReadRequestMethod = (&request).into();

  debug!("READ REQUEST {req_id} | METHOD: {method} | {client}");

  let targets = request.audit_targets();
  let exported = request.exported_environments();
  let args = ReadArgs {
    client: client.clone(),
    token,
    device_key,
    found_node: Default::default(),
  };
  let res = request
    .resolve(&args)
    .await
    .map_err(crate::db::sql::conflict_on_unique_violation);
  // The node a locator read found is recorded as found (a folder
  // read is not recorded at all).
  let targets = match (targets, args.found_node.get()) {
    (Some(targets), Some(found)) => {
      audit::with_found_node(targets, found)
    }
    (targets, _) => targets,
  };

  if let Err(e) = &res {
    debug!(
      "READ REQUEST {req_id} | METHOD: {method} | ERROR: {:#}",
      e.error
    );
  }

  // An export refused on the environments it named records each
  // refusal on its own environment (see [record_refused_export]).
  let refusal = match (&res, &exported) {
    (Err(e), Some(_)) => {
      e.error.downcast_ref::<secret::EnvironmentRefusal>()
    }
    _ => None,
  };
  match (targets, exported, refusal) {
    (Some(_), Some((references, inherits)), Some(refusal)) => {
      record_refused_export(
        method,
        &client,
        ip,
        &references,
        inherits,
        refusal,
      )
    }
    (Some(targets), ..) => audit::record(
      LogOperation::Read,
      method,
      &client,
      ip,
      targets,
      res.as_ref().err(),
    ),
    (None, ..) => {}
  }

  res.map(|res| res.0)
}

//

impl Resolve<ReadArgs> for GetVersion {
  async fn resolve(
    self,
    ReadArgs { .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    Ok(GetVersionResponse {
      version: env!("CARGO_PKG_VERSION").to_string(),
    })
  }
}

//

impl Resolve<ReadArgs> for GetCoreInfo {
  async fn resolve(
    self,
    _: &ReadArgs,
  ) -> mogh_error::Result<GetCoreInfoResponse> {
    let config = core_config();
    let implied = crate::permission::implied_group_access();
    let info = GetCoreInfoResponse {
      title: config.title.clone(),
      id: core_id().to_string(),
      implied_group_access: implied.any(),
      user_implied_group_access: implied.users,
      device_implied_group_access: implied.devices,
      default_checkpoint_retention: config
        .default_checkpoint_retention,
    };
    Ok(info)
  }
}

//

impl Resolve<ReadArgs> for GetUsername {
  async fn resolve(
    self,
    ReadArgs { client, .. }: &ReadArgs,
  ) -> Result<Self::Response, Self::Error> {
    // Backs the UI's account switcher (a user naming, and picturing,
    // the logins stored in its browser): devices have no use for
    // usernames.
    use cicada_client::entities::{
      capability::Capability, user::UserId,
    };
    client.users_only()?;
    // The own name needs nothing, another user's `user:list`
    // reaching it: required before the lookup, like every other
    // read, so a caller without it cannot tell which ids are users.
    // An admin's name too, unlike the other identity reads: admins
    // show as the actors of the audit log, which `user:list` names.
    let own = client.as_user().is_ok_and(|caller| {
      super::write::same_id(&caller.id, &UserId(self.user_id.clone()))
    });
    let access = if own {
      None
    } else {
      let access = crate::permission::Access::of(client).await?;
      access.require(Capability::UserList)?;
      Some(access)
    };
    let user = get_user(&self.user_id).await?;
    if let Some(access) = access {
      access
        .ensure_reaches_target(Capability::UserList, &user.groups)?;
    }
    Ok(GetUsernameResponse {
      username: user.username,
      // Stored as an empty string when the user has none.
      avatar: (!user.avatar.is_empty()).then_some(user.avatar),
    })
  }
}

#[cfg(test)]
mod tests {
  use std::path::PathBuf;

  use cicada_client::entities::{
    checkpoint::{CheckpointId, CheckpointTarget},
    environment::EnvironmentId,
    filesystem::FilesystemId,
    node::NodeId,
    secret::SecretId,
  };

  use super::*;

  /// The number of audit targets, or None when the read is not
  /// audited at all.
  fn audited(request: ReadRequest) -> Option<usize> {
    request.audit_targets().map(|targets| targets.len())
  }

  fn find_node() -> FindNode {
    FindNode {
      filesystem: FilesystemId::from_u128(1),
      inode: Some(2),
      parent: None,
      name: None,
      interpolated: false,
      environments: Vec::new(),
    }
  }

  /// Every read that returns decrypted secret values, file contents
  /// or checkpoint contents is audited, one target per addressed
  /// resource. (The target kinds and ids, as recorded, are pinned
  /// end to end by the db tests' `read_audit_suite`.)
  #[test]
  fn content_reads_are_audited() {
    let environments = vec![
      EnvironmentId::from_u128(1).0,
      String::from("by-name/child"),
    ];
    for (request, targets) in [
      (
        ReadRequest::GetSecret(GetSecret {
          id: SecretId::from_u128(1),
        }),
        1,
      ),
      (
        ReadRequest::FindSecret(FindSecret {
          name: String::from("API_KEY"),
          environment: String::from("prod"),
        }),
        1,
      ),
      // One record per listed environment, by id or by name, a
      // repeated reference once.
      (
        ReadRequest::GetEnvironmentEnvFile(GetEnvironmentEnvFile {
          environments: environments.clone(),
          local_only: false,
          keys: Vec::new(),
        }),
        2,
      ),
      (
        ReadRequest::GetEnvironmentEnvFile(GetEnvironmentEnvFile {
          environments: [environments.clone(), environments.clone()]
            .concat(),
          local_only: true,
          keys: Vec::new(),
        }),
        2,
      ),
      (
        ReadRequest::GetEnvironmentSecrets(GetEnvironmentSecrets {
          environments: environments.clone(),
          local_only: true,
          keys: Vec::new(),
        }),
        2,
      ),
      (
        ReadRequest::GetNode(GetNode {
          id: NodeId::from_u128(1),
          interpolated: true,
          environments: environments.clone(),
        }),
        1,
      ),
      (ReadRequest::FindNode(find_node()), 1),
      (
        ReadRequest::FindNodeWithPath(FindNodeWithPath {
          filesystem: FilesystemId::from_u128(1),
          path: PathBuf::from("/app/.env"),
          interpolated: false,
          environments: Vec::new(),
        }),
        1,
      ),
      (
        ReadRequest::GetCheckpoint(GetCheckpoint {
          id: CheckpointId::from_u128(1),
        }),
        1,
      ),
    ] {
      let method = ReadRequestMethod::from(&request);
      assert_eq!(audited(request), Some(targets), "{method}");
    }

    // A malformed id still records the (failing) read, target-less.
    assert_eq!(
      audited(ReadRequest::GetSecret(GetSecret {
        id: SecretId(String::from("not-an-id")),
      })),
      Some(0)
    );
  }

  /// The search input of the reads is bounded before they resolve
  /// ([ReadRequest::check_bounds]): the List* `terms` (a sample
  /// across the admin, scoped, own and archive listings and the
  /// logs) and the Search keyword, 400 past the caps.
  #[test]
  fn search_input_is_bounded() {
    use crate::db::sql::{MAX_SEARCH_TERM_CHARS, MAX_SEARCH_TERMS};
    let request = |kind: &str, params: &serde_json::Value| {
      serde_json::from_value::<ReadRequest>(serde_json::json!({
        "type": kind,
        "params": params,
      }))
      .unwrap()
    };
    let longest = "é".repeat(MAX_SEARCH_TERM_CHARS);
    let too_long = format!("{longest}x");
    for (kind, params) in [
      ("ListUsers", serde_json::json!({})),
      ("ListSecrets", serde_json::json!({})),
      (
        "ListNodes",
        serde_json::json!({ "filesystem": FilesystemId::from_u128(1) }),
      ),
      ("ListArchivedSecrets", serde_json::json!({})),
      ("ListApiTokens", serde_json::json!({})),
      ("ListLogs", serde_json::json!({})),
    ] {
      let with = |terms: Vec<&str>| {
        let mut params = params.clone();
        params["terms"] = serde_json::json!(terms);
        request(kind, &params).check_bounds()
      };
      with(vec![&longest; MAX_SEARCH_TERMS]).unwrap();
      for refused in [
        with(vec!["a"; MAX_SEARCH_TERMS + 1]),
        with(vec!["a", &too_long]),
      ] {
        assert_eq!(
          refused.unwrap_err().status,
          axum::http::StatusCode::BAD_REQUEST,
          "{kind}"
        );
      }
      // A NUL: Postgres text cannot hold one. Refused naming the
      // field, never with the database's error.
      refused_naming(with(vec!["a", "b\0c"]), "'terms'", kind);
    }
    let search = |keyword: &str| {
      request("Search", &serde_json::json!({ "keyword": keyword }))
        .check_bounds()
    };
    search(&longest).unwrap();
    assert_eq!(
      search(&too_long).unwrap_err().status,
      axum::http::StatusCode::BAD_REQUEST
    );
    refused_naming(search("a\0"), "'keyword'", "Search");
    for (kind, field) in [
      ("ListUsers", "groups"),
      ("ListDevices", "groups"),
      ("ListOnboardingKeys", "groups"),
      ("ListPolicies", "groups"),
      ("ListGroups", "names"),
    ] {
      let refused = request(
        kind,
        &serde_json::json!({ field: ["ops", "o\0ps"] }),
      )
      .check_bounds();
      refused_naming(refused, &format!("'{field}'"), kind);
    }
  }

  /// A 400 whose message names `field` and the NUL, and does not
  /// repeat what was sent.
  fn refused_naming(
    result: mogh_error::Result<()>,
    field: &str,
    kind: &str,
  ) {
    let e = result.unwrap_err();
    assert_eq!(
      e.status,
      axum::http::StatusCode::BAD_REQUEST,
      "{kind}"
    );
    let message = format!("{:#}", e.error);
    assert!(
      message.contains(field) && message.contains("NUL"),
      "{kind}: {message}"
    );
    assert!(!message.contains("ops"), "{kind}: {message}");
  }

  /// Metadata reads (names, ids, config, sizes) fire on every page
  /// view and are not audited, including the info reads that sit
  /// next to the content reads.
  #[test]
  fn metadata_reads_are_not_audited() {
    for request in [
      ReadRequest::ListSecrets(ListSecrets {
        environments: Vec::new(),
        terms: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
        local_only: false,
      }),
      ReadRequest::GetSecretInfo(GetSecretInfo {
        id: SecretId::from_u128(1),
      }),
      ReadRequest::FindNodeMetadata(FindNodeMetadata {
        filesystem: FilesystemId::from_u128(1),
        inode: Some(2),
        parent: None,
        name: None,
        interpolated: true,
        environments: vec![String::from("prod")],
      }),
      ReadRequest::FindNodeMetadataWithPath(
        FindNodeMetadataWithPath {
          filesystem: FilesystemId::from_u128(1),
          path: std::path::PathBuf::from("certs/ca.pem"),
          interpolated: true,
          environments: vec![String::from("prod")],
        },
      ),
      ReadRequest::ListNodes(ListNodes {
        filesystem: FilesystemId::from_u128(1),
        parent: 1,
        terms: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }),
      ReadRequest::GetCheckpointInfo(GetCheckpointInfo {
        id: CheckpointId::from_u128(1),
      }),
      ReadRequest::ListCheckpoints(ListCheckpoints {
        target: CheckpointTarget::Secret(SecretId::from_u128(1)),
        terms: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }),
      ReadRequest::GetEnvironmentsFingerprint(
        GetEnvironmentsFingerprint {
          environments: vec![String::from("prod")],
          keys: Vec::new(),
        },
      ),
      ReadRequest::GetEnvironment(GetEnvironment {
        environment: String::from("prod"),
      }),
    ] {
      let method = ReadRequestMethod::from(&request);
      assert_eq!(audited(request), None, "{method}");
    }
  }
}
