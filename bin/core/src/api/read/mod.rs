use axum::{Extension, Router, extract::Path, routing::post};
use cicada_client::api::read::*;
use mogh_auth_server::request_ip::RequestIp;
use mogh_error::{Json, Response};
use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use strum::{Display, EnumDiscriminants, EnumIter};
use tracing::Instrument as _;
use typeshare::typeshare;
use ulid::Ulid;

use cicada_client::entities::log::{LogOperation, LogTargetKind};

use crate::config::{core_config, core_keys};
use crate::{
  api::Variant,
  audit::{self, AuditTarget, NodeLocator},
  auth::{
    middleware::{Client, DeviceSession},
    token::TokenSession,
  },
  db::query::user::get_user,
};

pub mod api_key;
pub mod api_token;
pub mod archive;
pub mod checkpoint;
pub mod counts;
pub mod device;
pub mod encryption_key;
pub mod environment;
pub mod filesystem;
pub mod filesystem_provider;
pub mod group;
pub mod key_provider;
pub mod log;
pub mod login_provider;
pub mod node;
pub mod onboarding_key;
pub mod policy;
pub mod recovery_key;
pub mod search;
pub mod secret;
pub mod secret_mapping;
pub mod secret_provider;
pub mod signing_key;
pub mod trusted_issuer;
pub mod user;

pub struct ReadArgs {
  pub(crate) client: Client,
  /// The token session when the request authenticated with a
  /// short lived api token ([GetApiTokenInfo] reads it).
  pub(crate) token: Option<TokenSession>,
  /// The key a device request was signed with (the http signature,
  /// or the websocket session's key for tunneled requests), see
  /// [GetDevicePublicKeyInfo].
  pub(crate) device_key: Option<DeviceSession>,
}

/// The sort for a listing whose rows are redacted for non admins:
/// sorting by the redacted column (`redacted`) would leak the
/// hidden values' relative order through the row order, so for
/// non-admin clients it falls back to the default sort.
pub(crate) fn admin_sort<T: Default + PartialEq + Copy>(
  client: &Client,
  by: T,
  redacted: T,
) -> T {
  if by == redacted && !client.is_admin_user() {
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
  ListArchive(ListArchive),

  // ==== GROUP ====
  ListGroups(ListGroups),

  // ==== USER ====
  ListUsers(ListUsers),
  GetUser(GetUser),

  // ==== DEVICE ====
  ListDevices(ListDevices),
  GetDevice(GetDevice),
  GetDevicePublicKeyInfo(GetDevicePublicKeyInfo),

  // ==== ONBOARDING KEY ====
  ListOnboardingKeys(ListOnboardingKeys),
  GetOnboardingKey(GetOnboardingKey),
  ListRecoveryKeys(ListRecoveryKeys),

  // ==== POLICY ====
  ListPolicies(ListPolicies),
  GetPolicy(GetPolicy),

  // ==== FILESYSTEM ====
  ListFilesystems(ListFilesystems),
  GetFilesystem(GetFilesystem),
  ListArchivedFilesystems(ListArchivedFilesystems),

  // ==== NODE ====
  ListNodes(ListNodes),
  GetNode(GetNode),
  FindNode(FindNode),
  FindNodeMetadata(FindNodeMetadata),
  FindNodeWithPath(FindNodeWithPath),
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

  // ==== SECRET PROVIDER ====
  ListSecretProviders(ListSecretProviders),
  ListArchivedSecretProviders(ListArchivedSecretProviders),
  GetSecretProvider(GetSecretProvider),

  // ==== FILESYSTEM PROVIDER ====
  ListFilesystemProviders(ListFilesystemProviders),
  ListArchivedFilesystemProviders(ListArchivedFilesystemProviders),
  GetFilesystemProvider(GetFilesystemProvider),

  // ==== KEY PROVIDER ====
  ListKeyProviders(ListKeyProviders),
  ListArchivedKeyProviders(ListArchivedKeyProviders),
  GetKeyProvider(GetKeyProvider),

  // ==== LOGIN PROVIDER ====
  ListLoginProviders(ListLoginProviders),

  // ==== TRUSTED ISSUER ====
  ListTrustedIssuers(ListTrustedIssuers),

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
      | Search(_)
      | GetCounts(_)
      | ListArchive(_)
      | ListGroups(_)
      | ListUsers(_)
      | GetUser(_)
      | ListDevices(_)
      | GetDevice(_)
      | GetDevicePublicKeyInfo(_)
      | ListOnboardingKeys(_)
      | GetOnboardingKey(_)
      | ListRecoveryKeys(_)
      | ListPolicies(_)
      | GetPolicy(_)
      | ListFilesystems(_)
      | GetFilesystem(_)
      | ListArchivedFilesystems(_)
      | ListNodes(_)
      // Reveals a file's size only (measured after interpolation
      // when asked), never its contents: the FUSE attribute reads
      // go through it precisely so they stay off the audit trail.
      | FindNodeMetadata(_)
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
      | ListSecretProviders(_)
      | ListArchivedSecretProviders(_)
      | GetSecretProvider(_)
      | ListFilesystemProviders(_)
      | ListArchivedFilesystemProviders(_)
      | GetFilesystemProvider(_)
      | ListKeyProviders(_)
      | ListArchivedKeyProviders(_)
      | GetKeyProvider(_)
      | ListLoginProviders(_)
      | ListTrustedIssuers(_)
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
      // Any enabled user may call the kms api against a flagged
      // key, so every call is recorded against it (refused ones
      // too: dispatch records the outcome after the resolver, its
      // error included), by id when the reference is one, by name
      // otherwise.
      WrapKey(r) => encryption_key_target(&r.key),
      UnwrapKey(r) => encryption_key_target(&r.key),
    };
    Some(target.into_iter().collect())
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
/// otherwise. `inherits` (an export without `local_only`, which
/// serves the ancestors' secrets too) records each environment's
/// ancestors on its record, see [AuditTarget::inheriting].
fn environment_targets(
  environments: &[String],
  inherits: bool,
) -> Vec<AuditTarget> {
  use cicada_client::entities::environment::EnvironmentId;
  environments
    .iter()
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
  let req: ReadRequest =
    crate::api::request_from_variant(&variant, params)?;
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
        client = %client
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

  let req_id = Ulid::generate();
  let method: ReadRequestMethod = (&request).into();

  debug!("READ REQUEST {req_id} | METHOD: {method} | {client}");

  let targets = request.audit_targets();
  let res = request
    .resolve(&ReadArgs {
      client: client.clone(),
      token,
      device_key,
    })
    .await
    .map_err(crate::db::sql::conflict_on_unique_violation);

  if let Err(e) = &res {
    debug!(
      "READ REQUEST {req_id} | METHOD: {method} | ERROR: {:#}",
      e.error
    );
  }

  if let Some(targets) = targets {
    audit::record(
      LogOperation::Read,
      method,
      &client,
      ip,
      targets,
      res.as_ref().err(),
    );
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
    let info = GetCoreInfoResponse {
      title: config.title.clone(),
      public_key: core_keys().load().public.to_string(),
      implied_group_access: !config.disable_implied_group_access,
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
    client.users_only()?;
    let user = get_user(&self.user_id).await?;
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
    typeid::ResourceId as _,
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
      // One record per listed environment, by id or by name.
      (
        ReadRequest::GetEnvironmentEnvFile(GetEnvironmentEnvFile {
          environments: environments.clone(),
          local_only: false,
        }),
        2,
      ),
      (
        ReadRequest::GetEnvironmentSecrets(GetEnvironmentSecrets {
          environments: environments.clone(),
          local_only: true,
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
