use axum::{Extension, Router, extract::Path, routing::post};
use cicada_client::api::write::*;
use futures_util::future::BoxFuture;
use mogh_error::anyhow::Context as _;
use mogh_error::{
  AddStatusCode as _, AddStatusCodeError as _, Json, Response,
  StatusCode,
};
use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Postgres, Transaction};
use strum::{Display, EnumDiscriminants, EnumIter};
use tracing::Instrument as _;
use typeshare::typeshare;
use ulid::Ulid;

use cicada_client::entities::{
  Iso8601Timestamp,
  log::{LogOperation, LogTargetKind},
  typeid::decode_any,
};

use crate::{
  api::Variant,
  api::audit::{self, AuditTarget},
  auth::{
    middleware::{ApiKeySession, Client, DeviceSession},
    token::TokenSession,
  },
};

pub mod api_key;
pub mod api_token;
pub mod checkpoint;
pub mod device;
pub mod encryption_key;
pub mod environment;
pub mod filesystem;
pub mod filesystem_provider;
pub mod key_provider;
pub mod login_provider;
pub(crate) mod names;
pub mod node;
pub mod onboarding_key;
pub mod policy;
pub mod recovery_key;
pub mod secret;
pub mod secret_mapping;
pub mod secret_provider;
pub mod signing_key;
pub mod user;

pub struct WriteArgs {
  pub(crate) client: Client,
  /// The client request ip (forwarding headers honored from the
  /// trusted proxies only): [UpdateUser] refuses a self-applied
  /// `cidr_whitelist` that excludes it.
  pub(crate) ip: std::net::IpAddr,
  /// The api key behind a key-authenticated request
  /// ([CreateApiToken] mints from it).
  pub(crate) api_key: Option<ApiKeySession>,
  /// The token session when the request authenticated with a
  /// short lived api token (the token self-ops act on it).
  pub(crate) token: Option<TokenSession>,
  /// The key a device request was signed with (every device
  /// request has one: the http signature, or the websocket
  /// session's key for tunneled requests).
  /// [RetireOtherDevicePublicKeys] keeps it and removes the rest.
  pub(crate) device_key: Option<DeviceSession>,
}

/// An `expires` request field (unix milliseconds, 0 for never) as
/// the stored expiry. A value outside chrono's range would wrap
/// negative and land as "never expires": refused (400) instead.
///
/// The one rule for every credential carrying an `expires`: api
/// keys (the auth api's `CreateApiKey`), onboarding keys and
/// recovery keys.
pub(crate) fn expires_at_from_millis(
  millis: u64,
) -> mogh_error::Result<Option<Iso8601Timestamp>> {
  if millis == 0 {
    return Ok(None);
  }
  i64::try_from(millis)
    .ok()
    .and_then(|millis| Iso8601Timestamp::from_timestamp(millis / 1_000, 0))
    .map(Some)
    .context(
      "Invalid 'expires': not a representable unix millisecond timestamp",
    )
    .status_code(StatusCode::BAD_REQUEST)
}

/// Span field helpers for the handlers' `#[instrument]` fields:
/// resource ids as their bare strings (the id newtypes have no
/// Display) and id batches comma-joined. Every handler lists its
/// fields explicitly under `skip_all`, so request fields carrying
/// secret material (data, credentials, keys, passwords) never
/// reach the span.
pub(crate) mod span {
  use cicada_client::entities::typeid::ResourceId;

  pub(crate) fn id(id: &Option<impl ResourceId>) -> Option<&str> {
    id.as_ref().map(ResourceId::id_str)
  }

  pub(crate) fn ids(ids: &[impl ResourceId]) -> String {
    ids
      .iter()
      .map(ResourceId::id_str)
      .collect::<Vec<_>>()
      .join(",")
  }

  pub(crate) fn opt_ids(
    list: &Option<Vec<impl ResourceId>>,
  ) -> Option<String> {
    list.as_deref().map(ids)
  }
}

/// Trim an optional request string, mapping whitespace-only to
/// None. Shared by the write handlers' field normalization.
pub(crate) fn trimmed(field: Option<String>) -> Option<String> {
  field.and_then(|field| {
    let trimmed = field.trim();
    if trimmed.is_empty() {
      None
    } else {
      Some(trimmed.to_string())
    }
  })
}

/// Paths on the Core host are a super admin's to set: the fields
/// naming a file Core reads (a provider's `token_path`,
/// `certificate_path` / `certificate_key_path`, a Disk key's `path`)
/// or a local repository it clones (a filesystem provider endpoint
/// that is not an https url). Core sends a credential file's
/// contents to the provider's endpoint (a Vault token header, a
/// Barbican / KMS request, git basic auth), which the admin also
/// picks: any readable file (the JWT secret, enough to forge a super
/// admin session; the database password; Disk key files) would
/// leave the host. A Disk key reads (and adopts) an existing key
/// file, or writes a new one.
///
/// 403 for anyone else when `new` (the trimmed request value) is set
/// and differs from `current` (the stored value; None on a create).
/// Leaving it out, re-sending the stored value, or clearing it (a
/// blank value, which the handlers pass as None) is open to every
/// admin: none of those points Core at a new file.
pub(crate) fn ensure_host_path_allowed(
  client: &Client,
  field: &str,
  new: Option<&str>,
  current: Option<&str>,
) -> mogh_error::Result<()> {
  let Some(new) = new.filter(|new| !new.is_empty()) else {
    return Ok(());
  };
  if current == Some(new)
    || client.as_user().is_ok_and(|user| user.super_admin)
  {
    return Ok(());
  }
  Err(
    mogh_error::anyhow::anyhow!(
      "Only a super admin can set '{field}': it names a file on the \
      Core host for Core to read (a provider's credential file is \
      sent on to the provider's endpoint)"
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

/// Whether an update moves an endpoint field: the request's
/// normalized value (None = left out) is set and differs from the
/// stored one.
pub(crate) fn endpoint_moved(
  new: Option<&str>,
  stored: Option<&str>,
) -> bool {
  new.is_some_and(|new| Some(new) != stored)
}

/// The endpoint re-entry rule of the secret, key and filesystem
/// providers: Core sends a provider's credential (the inline one or
/// the credential files' contents) to the endpoints it names, so an
/// update moving one of them (`endpoint`, a Barbican provider's
/// `auth_endpoint`) on a provider holding a credential is refused
/// (400) unless the same request enters the credential again
/// (`reentered`): an inline credential, or, from a super admin
/// only, the credential file path(s). The stored credential is
/// never sent to an endpoint the admin who sets it could not read
/// it from. A provider holding no credential moves freely.
///
/// The handlers run it twice: on their early read, for a fast 400
/// before anything is encrypted, and on the row locked by the
/// update's transaction (the decisive check: an update committed in
/// between, storing a credential or moving the endpoint, is seen).
pub(crate) fn ensure_credential_reentered(
  moved: bool,
  holds_credential: bool,
  reentered: bool,
) -> mogh_error::Result<()> {
  if !moved || !holds_credential || reentered {
    return Ok(());
  }
  Err(
    mogh_error::anyhow::anyhow!(
      "Changing the endpoint needs the credential again in the same \
      request (the stored one is never sent to a new endpoint): send \
      'credential', or as a super admin the credential file path"
    )
    .status_code(StatusCode::BAD_REQUEST),
  )
}

/// The `credential_id` a Cicada provider update leaves: None when
/// cleared (`clear`: an empty string sent), else the request's
/// normalized value, else the stored one.
pub(crate) fn merged_credential_id<'a>(
  stored: Option<&'a str>,
  request: Option<&'a str>,
  clear: bool,
) -> Option<&'a str> {
  if clear { None } else { request.or(stored) }
}

/// Whether a Cicada provider update changes its `credential_id`:
/// the remote api key, or the auth mode (set = api key, cleared =
/// signing key).
pub(crate) fn credential_id_moved(
  stored: Option<&str>,
  request: Option<&str>,
  clear: bool,
) -> bool {
  merged_credential_id(stored, request, clear) != stored
}

/// The credential id rule of the Cicada providers: changing
/// `credential_id` needs the credential again in the same request
/// (`reentered`, as for [ensure_credential_reentered]). The stored
/// credential belongs to the old key (an api secret is per key), or
/// to the other auth mode (the formats are disjoint), so kept it
/// could only fail — each attempt a counted auth failure on the
/// remote.
pub(crate) fn ensure_credential_id_reentered(
  moved: bool,
  reentered: bool,
) -> mogh_error::Result<()> {
  if !moved || reentered {
    return Ok(());
  }
  Err(
    mogh_error::anyhow::anyhow!(
      "Changing 'credential_id' (the remote api key, or the auth \
      mode) needs the credential again in the same request (the \
      stored one belongs to the old key): send 'credential', or as a \
      super admin the credential file path"
    )
    .status_code(StatusCode::BAD_REQUEST),
  )
}

/// The race check of a Cicada provider update re-entering the
/// credential: it was parsed / probed against `validated` (the
/// credential id merged from the early read); on the locked row the
/// merge must give the same id, else a concurrent update changed it
/// (409).
pub(crate) fn ensure_credential_id_unchanged(
  validated: Option<Option<&str>>,
  locked: Option<&str>,
) -> mogh_error::Result<()> {
  match validated {
    Some(validated) if validated != locked => Err(
      mogh_error::anyhow::anyhow!(
        "The provider's 'credential_id' changed concurrently; retry"
      )
      .status_code(StatusCode::CONFLICT),
    ),
    _ => Ok(()),
  }
}

/// The race check of a Cicada provider update that probed the
/// remote: the locked row must still hold the endpoint the probe
/// verified (a concurrent update moving it would otherwise have the
/// new credential stored against an endpoint it was never probed
/// with), else 409.
pub(crate) fn ensure_probed_endpoint_unchanged(
  probed: Option<&str>,
  request: Option<&str>,
  stored: &str,
) -> mogh_error::Result<()> {
  match probed {
    Some(probed) if request.unwrap_or(stored) != probed => Err(
      mogh_error::anyhow::anyhow!(
        "The provider's endpoint changed concurrently; retry"
      )
      .status_code(StatusCode::CONFLICT),
    ),
    _ => Ok(()),
  }
}

/// The batch restore loop shared by the BatchRestore* handlers,
/// all or nothing: one transaction for the whole batch, `restore`
/// applied per id in request order on it, and the first failure
/// (unknown id, not archived, name race, ...) rolls every earlier
/// restore back and returns that error. The transaction commits
/// only after every id succeeded; the results come back in the
/// same order as the ids. Side effects that must not precede the
/// commit (cache invalidation, key initialization, decrypting the
/// response rows) belong in the handler after this returns.
///
/// `restore` returns a boxed future (an `async` closure would do,
/// but its higher-ranked borrow of the transaction trips the Send
/// check of the spawned dispatch):
/// `|tx, id| Box::pin(restore_on(tx, id))`.
pub(crate) async fn restore_all_in_tx<I, T>(
  ids: Vec<I>,
  mut restore: impl for<'a> FnMut(
    &'a mut Transaction<'static, Postgres>,
    I,
  )
    -> BoxFuture<'a, mogh_error::Result<T>>,
) -> mogh_error::Result<Vec<T>> {
  let mut tx = crate::db::pool()
    .begin()
    .await
    .context("Failed to begin batch restore transaction")?;
  let mut restored = Vec::with_capacity(ids.len());
  for id in ids {
    restored.push(restore(&mut tx, id).await?);
  }
  tx.commit()
    .await
    .context("Failed to commit batch restore transaction")?;
  Ok(restored)
}

/// The encryption key for a secret / filesystem provider's inline
/// credential: the requested key (checked to exist and be active),
/// the provider's current key, or the instance default key. Key
/// providers bootstrap differently (see [key_provider]), and login
/// providers' client secrets are app secrets, always sealed under
/// the app key ([crate::encryption::seal_app_secret]).
pub(crate) async fn credential_encryption_key(
  requested: Option<
    cicada_client::entities::encryption_key::EncryptionKeyId,
  >,
  current: Option<
    cicada_client::entities::encryption_key::EncryptionKeyId,
  >,
) -> mogh_error::Result<
  cicada_client::entities::encryption_key::EncryptionKeyId,
> {
  use mogh_error::{
    AddStatusCodeError as _, StatusCode, anyhow::anyhow,
  };
  if let Some(id) = requested {
    let key =
      crate::db::query::encryption_key::get_encryption_key(&id.0)
        .await?;
    if key.archived.is_some() {
      return Err(
        anyhow!(
          "Encryption key '{}' is archived. Restore it before use.",
          key.name
        )
        .status_code(StatusCode::BAD_REQUEST),
      );
    }
    return Ok(key.id);
  }
  if let Some(id) = current {
    return Ok(id);
  }
  Ok(
    crate::db::query::encryption_key::default_encryption_key()
      .await?
      .id,
  )
}

#[typeshare]
#[derive(
  Debug, Clone, Serialize, Deserialize, Resolve, EnumDiscriminants,
)]
// EnumIter: the db tests' admin gate suite walks every method
// (its exhaustive match classifies each one, so a new request is
// classified there before the tests compile).
#[strum_discriminants(
  name(WriteRequestMethod),
  derive(Display, EnumIter)
)]
#[args(WriteArgs)]
#[response(Response)]
#[error(mogh_error::Error)]
#[serde(tag = "type", content = "params")]
pub(crate) enum WriteRequest {
  // ==== USER ====
  CreateUser(CreateUser),
  UpdateUser(UpdateUser),
  DeleteUser(DeleteUser),
  BatchDeleteUsers(BatchDeleteUsers),

  // ==== DEVICE ====
  CreateDevice(CreateDevice),
  UpdateDevice(UpdateDevice),
  AddDevicePublicKey(AddDevicePublicKey),
  RetireOtherDevicePublicKeys(RetireOtherDevicePublicKeys),
  DeleteDevice(DeleteDevice),
  BatchDeleteDevices(BatchDeleteDevices),
  SendDeviceCommand(SendDeviceCommand),

  // ==== ONBOARDING KEY ====
  CreateOnboardingKey(CreateOnboardingKey),
  UpdateOnboardingKey(UpdateOnboardingKey),
  DeleteOnboardingKey(DeleteOnboardingKey),
  BatchDeleteOnboardingKeys(BatchDeleteOnboardingKeys),

  // ==== RECOVERY KEY ====
  CreateRecoveryKey(CreateRecoveryKey),
  DeleteRecoveryKey(DeleteRecoveryKey),
  BatchDeleteRecoveryKeys(BatchDeleteRecoveryKeys),
  RecoverDevice(RecoverDevice),

  // ==== FILESYSTEM ====
  CreateFilesystem(CreateFilesystem),
  UpdateFilesystem(UpdateFilesystem),
  DeleteFilesystem(DeleteFilesystem),
  BatchDeleteFilesystems(BatchDeleteFilesystems),
  RestoreFilesystem(RestoreFilesystem),
  BatchRestoreFilesystems(BatchRestoreFilesystems),
  RefreshFilesystem(RefreshFilesystem),

  // ==== NODE ====
  CreateNode(CreateNode),
  UpdateNode(UpdateNode),
  UpdateNodeData(UpdateNodeData),
  UpdateNodeDataBytes(UpdateNodeDataBytes),
  SyncFilesystemFiles(SyncFilesystemFiles),
  RotateNodeEnvelopeKey(RotateNodeEnvelopeKey),
  MoveNode(MoveNode),
  CopyNode(CopyNode),
  DeleteNode(DeleteNode),
  BatchDeleteNodes(BatchDeleteNodes),
  RestoreNode(RestoreNode),
  BatchRestoreNodes(BatchRestoreNodes),

  // ==== CHECKPOINT ====
  UpdateCheckpoint(UpdateCheckpoint),
  UpdateCheckpointEncryptionKey(UpdateCheckpointEncryptionKey),
  RotateCheckpointEnvelopeKey(RotateCheckpointEnvelopeKey),
  DeleteCheckpoint(DeleteCheckpoint),
  BatchDeleteCheckpoints(BatchDeleteCheckpoints),

  // ==== ENVIRONMENT ====
  CreateEnvironment(CreateEnvironment),
  UpdateEnvironment(UpdateEnvironment),
  DeleteEnvironment(DeleteEnvironment),
  BatchDeleteEnvironments(BatchDeleteEnvironments),
  RestoreEnvironment(RestoreEnvironment),
  BatchRestoreEnvironments(BatchRestoreEnvironments),

  // ==== SECRET ====
  CreateSecret(CreateSecret),
  UpdateSecret(UpdateSecret),
  UpdateSecretData(UpdateSecretData),
  UpdateEnvironmentEnvFile(UpdateEnvironmentEnvFile),
  RotateSecretEnvelopeKey(RotateSecretEnvelopeKey),
  DeleteSecret(DeleteSecret),
  BatchDeleteSecrets(BatchDeleteSecrets),
  RestoreSecret(RestoreSecret),
  BatchRestoreSecrets(BatchRestoreSecrets),

  // ==== FILESYSTEM PROVIDER ====
  CreateFilesystemProvider(CreateFilesystemProvider),
  UpdateFilesystemProvider(UpdateFilesystemProvider),
  UpdateFilesystemProviderEncryptionKey(
    UpdateFilesystemProviderEncryptionKey,
  ),
  RotateFilesystemProviderEnvelopeKey(
    RotateFilesystemProviderEnvelopeKey,
  ),
  RefreshFilesystemProvider(RefreshFilesystemProvider),
  TestFilesystemProvider(TestFilesystemProvider),
  DeleteFilesystemProvider(DeleteFilesystemProvider),
  BatchDeleteFilesystemProviders(BatchDeleteFilesystemProviders),
  RestoreFilesystemProvider(RestoreFilesystemProvider),
  BatchRestoreFilesystemProviders(BatchRestoreFilesystemProviders),

  // ==== SECRET MAPPING ====
  CreateSecretMapping(CreateSecretMapping),
  UpdateSecretMapping(UpdateSecretMapping),
  TestSecretMapping(TestSecretMapping),
  DeleteSecretMapping(DeleteSecretMapping),
  BatchDeleteSecretMappings(BatchDeleteSecretMappings),

  // ==== SECRET PROVIDER ====
  CreateSecretProvider(CreateSecretProvider),
  UpdateSecretProvider(UpdateSecretProvider),
  UpdateSecretProviderEncryptionKey(
    UpdateSecretProviderEncryptionKey,
  ),
  RotateSecretProviderEnvelopeKey(RotateSecretProviderEnvelopeKey),
  TestSecretProvider(TestSecretProvider),
  DeleteSecretProvider(DeleteSecretProvider),
  BatchDeleteSecretProviders(BatchDeleteSecretProviders),
  RestoreSecretProvider(RestoreSecretProvider),
  BatchRestoreSecretProviders(BatchRestoreSecretProviders),

  // ==== KEY PROVIDER ====
  CreateKeyProvider(CreateKeyProvider),
  UpdateKeyProvider(UpdateKeyProvider),
  UpdateKeyProviderEncryptionKey(UpdateKeyProviderEncryptionKey),
  RotateKeyProviderEnvelopeKey(RotateKeyProviderEnvelopeKey),
  TestKeyProvider(TestKeyProvider),
  DeleteKeyProvider(DeleteKeyProvider),
  BatchDeleteKeyProviders(BatchDeleteKeyProviders),
  RestoreKeyProvider(RestoreKeyProvider),
  BatchRestoreKeyProviders(BatchRestoreKeyProviders),

  // ==== LOGIN PROVIDER ====
  RotateLoginProviderEnvelopeKey(RotateLoginProviderEnvelopeKey),

  // ==== ENCRYPTION KEY ====
  CreateEncryptionKey(CreateEncryptionKey),
  UpdateEncryptionKey(UpdateEncryptionKey),
  InitializeEncryptionKey(InitializeEncryptionKey),
  UninitializeEncryptionKey(UninitializeEncryptionKey),
  RotateEncryptionKey(RotateEncryptionKey),
  DeleteEncryptionKey(DeleteEncryptionKey),
  BatchDeleteEncryptionKeys(BatchDeleteEncryptionKeys),
  RestoreEncryptionKey(RestoreEncryptionKey),
  BatchRestoreEncryptionKeys(BatchRestoreEncryptionKeys),

  // ==== POLICY ====
  CreatePolicy(CreatePolicy),
  UpdatePolicy(UpdatePolicy),
  DeletePolicy(DeletePolicy),
  BatchDeletePolicies(BatchDeletePolicies),

  // ==== API KEY ====
  UpdateApiKey(UpdateApiKey),
  BatchDeleteApiKeys(BatchDeleteApiKeys),

  // ==== SIGNING KEY ====
  UpdateSigningKey(UpdateSigningKey),
  BatchDeleteSigningKeys(BatchDeleteSigningKeys),

  // ==== API TOKEN ====
  CreateApiToken(CreateApiToken),
  RenewApiToken(RenewApiToken),
  RevokeApiToken(RevokeApiToken),
}

impl WriteRequest {
  /// The resources the request addresses, for the audit trail.
  /// Batch requests return one target per id, producing one audit
  /// record per resource.
  pub(crate) fn audit_targets(&self) -> Vec<AuditTarget> {
    use LogTargetKind::*;
    use WriteRequest::*;
    let target = match self {
      // ==== USER ====
      CreateUser(r) => AuditTarget::name(User, &r.username),
      UpdateUser(r) => AuditTarget::id(User, &r.id),
      DeleteUser(r) => AuditTarget::id(User, &r.id),
      BatchDeleteUsers(r) => {
        return AuditTarget::ids(User, &r.ids);
      }

      // ==== DEVICE ====
      CreateDevice(r) => AuditTarget::name(Device, &r.name),
      UpdateDevice(r) => AuditTarget::id(Device, &r.id),
      // The device self-ops name no target: the actor is the
      // device itself, and the record carries the actor.
      AddDevicePublicKey(_) | RetireOtherDevicePublicKeys(_) => {
        return Vec::new();
      }
      DeleteDevice(r) => AuditTarget::id(Device, &r.id),
      BatchDeleteDevices(r) => {
        return AuditTarget::ids(Device, &r.ids);
      }
      SendDeviceCommand(r) => AuditTarget::id(Device, &r.device),

      // ==== ONBOARDING KEY ====
      CreateOnboardingKey(r) => {
        AuditTarget::name(OnboardingKey, &r.name)
      }
      UpdateOnboardingKey(r) => AuditTarget::id(OnboardingKey, &r.id),
      DeleteOnboardingKey(r) => AuditTarget::id(OnboardingKey, &r.id),
      BatchDeleteOnboardingKeys(r) => {
        return AuditTarget::ids(OnboardingKey, &r.ids);
      }

      // ==== RECOVERY KEY ====
      // A new recovery key is recorded against its device (its
      // target), so the logs filtered by the device show it was
      // handed one.
      CreateRecoveryKey(r) => AuditTarget::id(Device, &r.device),
      DeleteRecoveryKey(r) => AuditTarget::id(RecoveryKey, &r.id),
      BatchDeleteRecoveryKeys(r) => {
        return AuditTarget::ids(RecoveryKey, &r.ids);
      }
      // The request names no device: the dispatcher targets the
      // one the recovery key recovers.
      RecoverDevice(_) => return Vec::new(),

      // ==== FILESYSTEM ====
      CreateFilesystem(r) => AuditTarget::name(Filesystem, &r.name),
      UpdateFilesystem(r) => AuditTarget::id(Filesystem, &r.id),
      DeleteFilesystem(r) => AuditTarget::id(Filesystem, &r.id),
      BatchDeleteFilesystems(r) => {
        return AuditTarget::ids(Filesystem, &r.ids);
      }
      RestoreFilesystem(r) => AuditTarget::id(Filesystem, &r.id),
      BatchRestoreFilesystems(r) => {
        return AuditTarget::ids(Filesystem, &r.ids);
      }
      RefreshFilesystem(r) => AuditTarget::id(Filesystem, &r.id),

      // ==== NODE ====
      CreateNode(r) => AuditTarget::node_name(&r.name, &r.filesystem),
      UpdateNode(r) => AuditTarget::id(Node, &r.id),
      UpdateNodeData(r) => AuditTarget::id(Node, &r.id),
      // The write addresses one node by inode: enrichment
      // resolves it, so a FUSE write shows under the file rather
      // than only its filesystem.
      UpdateNodeDataBytes(r) => {
        AuditTarget::node(audit::NodeLocator::Find(
          cicada_client::api::read::FindNode::with_inode(
            r.filesystem.clone(),
            r.inode,
            r.interpolated,
            r.environments.clone(),
          ),
        ))
      }
      // The filesystem-level record; the resolver records one
      // Create / Update / Delete per node it actually changed.
      SyncFilesystemFiles(r) => {
        AuditTarget::id(Filesystem, &r.filesystem)
      }
      RotateNodeEnvelopeKey(r) => AuditTarget::id(Node, &r.id),
      // Enrichment fills the node's owning filesystem after the
      // move, so cross filesystem moves record the destination.
      MoveNode(r) => AuditTarget::id(Node, &r.id),
      // The source (by id) and the copy the request creates (by
      // name): the created id is lifted onto the name target by
      // the dispatch, and enrichment fills in its filesystem.
      CopyNode(r) => {
        return [
          AuditTarget::id(Node, &r.id),
          AuditTarget::name(Node, &r.name),
        ]
        .into_iter()
        .flatten()
        .collect();
      }
      DeleteNode(r) => AuditTarget::id(Node, &r.id),
      BatchDeleteNodes(r) => {
        return AuditTarget::ids(Node, &r.ids);
      }
      RestoreNode(r) => AuditTarget::id(Node, &r.id),
      BatchRestoreNodes(r) => {
        return AuditTarget::ids(Node, &r.ids);
      }

      // ==== CHECKPOINT ====
      UpdateCheckpoint(r) => AuditTarget::id(Checkpoint, &r.id),
      UpdateCheckpointEncryptionKey(r) => {
        AuditTarget::id(Checkpoint, &r.id)
      }
      RotateCheckpointEnvelopeKey(r) => {
        AuditTarget::id(Checkpoint, &r.id)
      }
      DeleteCheckpoint(r) => AuditTarget::id(Checkpoint, &r.id),
      BatchDeleteCheckpoints(r) => {
        return AuditTarget::ids(Checkpoint, &r.ids);
      }

      // ==== ENVIRONMENT ====
      CreateEnvironment(r) => AuditTarget::name(Environment, &r.name),
      UpdateEnvironment(r) => AuditTarget::id(Environment, &r.id),
      DeleteEnvironment(r) => AuditTarget::id(Environment, &r.id),
      BatchDeleteEnvironments(r) => {
        return AuditTarget::ids(Environment, &r.ids);
      }
      RestoreEnvironment(r) => AuditTarget::id(Environment, &r.id),
      BatchRestoreEnvironments(r) => {
        return AuditTarget::ids(Environment, &r.ids);
      }

      // ==== SECRET ====
      // The created secret, carrying its environment: the record
      // shows in the environment's trail without a second row.
      CreateSecret(r) => AuditTarget::name(Secret, &r.name)
        .map(|target| target.in_environment(&r.environment)),
      UpdateSecret(r) => AuditTarget::id(Secret, &r.id),
      UpdateSecretData(r) => AuditTarget::id(Secret, &r.id),
      // The environment-level record; the resolver records one
      // Create / Update / Delete per secret it actually changed.
      UpdateEnvironmentEnvFile(r) => {
        AuditTarget::id(Environment, &r.environment)
      }
      RotateSecretEnvelopeKey(r) => AuditTarget::id(Secret, &r.id),
      DeleteSecret(r) => AuditTarget::id(Secret, &r.id),
      BatchDeleteSecrets(r) => {
        return AuditTarget::ids(Secret, &r.ids);
      }
      RestoreSecret(r) => AuditTarget::id(Secret, &r.id),
      BatchRestoreSecrets(r) => {
        return AuditTarget::ids(Secret, &r.ids);
      }

      // ==== FILESYSTEM PROVIDER ====
      CreateFilesystemProvider(r) => {
        AuditTarget::name(FilesystemProvider, &r.name)
      }
      UpdateFilesystemProvider(r) => {
        AuditTarget::id(FilesystemProvider, &r.id)
      }
      UpdateFilesystemProviderEncryptionKey(r) => {
        AuditTarget::id(FilesystemProvider, &r.id)
      }
      RotateFilesystemProviderEnvelopeKey(r) => {
        AuditTarget::id(FilesystemProvider, &r.id)
      }
      RefreshFilesystemProvider(r) => {
        AuditTarget::id(FilesystemProvider, &r.id)
      }
      TestFilesystemProvider(r) => {
        AuditTarget::id(FilesystemProvider, &r.id)
      }
      DeleteFilesystemProvider(r) => {
        AuditTarget::id(FilesystemProvider, &r.id)
      }
      BatchDeleteFilesystemProviders(r) => {
        return AuditTarget::ids(FilesystemProvider, &r.ids);
      }
      RestoreFilesystemProvider(r) => {
        AuditTarget::id(FilesystemProvider, &r.id)
      }
      BatchRestoreFilesystemProviders(r) => {
        return AuditTarget::ids(FilesystemProvider, &r.ids);
      }

      // ==== SECRET MAPPING ====
      CreateSecretMapping(r) => {
        AuditTarget::name(SecretMapping, &r.name)
      }
      UpdateSecretMapping(r) => AuditTarget::id(SecretMapping, &r.id),
      TestSecretMapping(r) => AuditTarget::id(SecretMapping, &r.id),
      DeleteSecretMapping(r) => AuditTarget::id(SecretMapping, &r.id),
      BatchDeleteSecretMappings(r) => {
        return AuditTarget::ids(SecretMapping, &r.ids);
      }

      // ==== SECRET PROVIDER ====
      CreateSecretProvider(r) => {
        AuditTarget::name(SecretProvider, &r.name)
      }
      UpdateSecretProvider(r) => {
        AuditTarget::id(SecretProvider, &r.id)
      }
      UpdateSecretProviderEncryptionKey(r) => {
        AuditTarget::id(SecretProvider, &r.id)
      }
      RotateSecretProviderEnvelopeKey(r) => {
        AuditTarget::id(SecretProvider, &r.id)
      }
      TestSecretProvider(r) => AuditTarget::id(SecretProvider, &r.id),
      DeleteSecretProvider(r) => {
        AuditTarget::id(SecretProvider, &r.id)
      }
      BatchDeleteSecretProviders(r) => {
        return AuditTarget::ids(SecretProvider, &r.ids);
      }
      RestoreSecretProvider(r) => {
        AuditTarget::id(SecretProvider, &r.id)
      }
      BatchRestoreSecretProviders(r) => {
        return AuditTarget::ids(SecretProvider, &r.ids);
      }

      // ==== KEY PROVIDER ====
      CreateKeyProvider(r) => AuditTarget::name(KeyProvider, &r.name),
      UpdateKeyProvider(r) => AuditTarget::id(KeyProvider, &r.id),
      UpdateKeyProviderEncryptionKey(r) => {
        AuditTarget::id(KeyProvider, &r.id)
      }
      RotateKeyProviderEnvelopeKey(r) => {
        AuditTarget::id(KeyProvider, &r.id)
      }
      TestKeyProvider(r) => AuditTarget::id(KeyProvider, &r.id),
      DeleteKeyProvider(r) => AuditTarget::id(KeyProvider, &r.id),
      BatchDeleteKeyProviders(r) => {
        return AuditTarget::ids(KeyProvider, &r.ids);
      }
      RestoreKeyProvider(r) => AuditTarget::id(KeyProvider, &r.id),
      BatchRestoreKeyProviders(r) => {
        return AuditTarget::ids(KeyProvider, &r.ids);
      }

      // ==== LOGIN PROVIDER ====
      RotateLoginProviderEnvelopeKey(r) => {
        AuditTarget::id(LoginProvider, &r.id)
      }

      // ==== ENCRYPTION KEY ====
      CreateEncryptionKey(r) => {
        AuditTarget::name(EncryptionKey, &r.name)
      }
      UpdateEncryptionKey(r) => AuditTarget::id(EncryptionKey, &r.id),
      InitializeEncryptionKey(r) => {
        AuditTarget::id(EncryptionKey, &r.id)
      }
      UninitializeEncryptionKey(r) => {
        AuditTarget::id(EncryptionKey, &r.id)
      }
      RotateEncryptionKey(r) => {
        return [
          AuditTarget::id(EncryptionKey, &r.from),
          AuditTarget::id(EncryptionKey, &r.to),
        ]
        .into_iter()
        .flatten()
        .collect();
      }
      DeleteEncryptionKey(r) => AuditTarget::id(EncryptionKey, &r.id),
      BatchDeleteEncryptionKeys(r) => {
        return AuditTarget::ids(EncryptionKey, &r.ids);
      }
      RestoreEncryptionKey(r) => {
        AuditTarget::id(EncryptionKey, &r.id)
      }
      BatchRestoreEncryptionKeys(r) => {
        return AuditTarget::ids(EncryptionKey, &r.ids);
      }

      // ==== POLICY ====
      CreatePolicy(r) => AuditTarget::name(Policy, &r.name),
      UpdatePolicy(r) => AuditTarget::id(Policy, &r.id),
      DeletePolicy(r) => AuditTarget::id(Policy, &r.id),
      BatchDeletePolicies(r) => {
        return AuditTarget::ids(Policy, &r.ids);
      }

      // ==== API KEY ====
      UpdateApiKey(r) => AuditTarget::id(ApiKey, &r.id),
      BatchDeleteApiKeys(r) => {
        return AuditTarget::ids(ApiKey, &r.ids);
      }

      // ==== SIGNING KEY ====
      UpdateSigningKey(r) => AuditTarget::id(SigningKey, &r.id),
      BatchDeleteSigningKeys(r) => {
        return AuditTarget::ids(SigningKey, &r.ids);
      }

      // ==== API TOKEN ====
      // Mint / renew / self-revoke address no persisted named
      // resource: the record carries the actor and method alone.
      CreateApiToken(_) | RenewApiToken(_) => {
        return Vec::new();
      }
      // A revoke by id addresses that token row.
      RevokeApiToken(r) => match &r.id {
        Some(id) => AuditTarget::id(ApiToken, id),
        None => return Vec::new(),
      },
    };
    target.into_iter().collect()
  }

  /// The operation class recorded to the audit trail. Delete
  /// records on archivable resources are refined to Archive at
  /// record time when the request archived instead of removed
  /// (see `api::audit`). Exhaustive on purpose: new request
  /// variants must pick a class here.
  fn audit_operation(&self) -> LogOperation {
    use WriteRequestMethod::*;
    match WriteRequestMethod::from(self) {
      // Requests creating a resource (CopyNode creates the copy).
      CreateUser
      | CreateDevice
      | CreateOnboardingKey
      | CreateRecoveryKey
      | CreateFilesystem
      | CreateNode
      | CopyNode
      | CreateEnvironment
      | CreateSecret
      | CreateFilesystemProvider
      | CreateSecretMapping
      | CreateSecretProvider
      | CreateKeyProvider
      | CreateEncryptionKey
      | CreatePolicy
      | CreateApiToken => LogOperation::Create,

      // Requests removing (or, for archivable kinds, archiving) a
      // resource.
      DeleteUser
      | BatchDeleteUsers
      | DeleteDevice
      | BatchDeleteDevices
      | DeleteOnboardingKey
      | BatchDeleteOnboardingKeys
      | DeleteRecoveryKey
      | BatchDeleteRecoveryKeys
      | DeleteFilesystem
      | BatchDeleteFilesystems
      | DeleteNode
      | BatchDeleteNodes
      | DeleteCheckpoint
      | BatchDeleteCheckpoints
      | DeleteEnvironment
      | BatchDeleteEnvironments
      | DeleteSecret
      | BatchDeleteSecrets
      | DeleteFilesystemProvider
      | BatchDeleteFilesystemProviders
      | DeleteSecretMapping
      | BatchDeleteSecretMappings
      | DeleteSecretProvider
      | BatchDeleteSecretProviders
      | DeleteKeyProvider
      | BatchDeleteKeyProviders
      | DeleteEncryptionKey
      | BatchDeleteEncryptionKeys
      | DeletePolicy
      | BatchDeletePolicies
      | BatchDeleteApiKeys
      | BatchDeleteSigningKeys
      | RevokeApiToken => LogOperation::Delete,

      // Everything else acts on an existing resource: updates,
      // moves, restores, rotations, refreshes, inits, tests.
      UpdateUser
      | UpdateDevice
      | AddDevicePublicKey
      | RetireOtherDevicePublicKeys
      | SendDeviceCommand
      | UpdateOnboardingKey
      | RecoverDevice
      | UpdateFilesystem
      | RestoreFilesystem
      | BatchRestoreFilesystems
      | RefreshFilesystem
      | UpdateNode
      | UpdateNodeData
      | UpdateNodeDataBytes
      | SyncFilesystemFiles
      | RotateNodeEnvelopeKey
      | MoveNode
      | RestoreNode
      | BatchRestoreNodes
      | UpdateCheckpoint
      | UpdateCheckpointEncryptionKey
      | RotateCheckpointEnvelopeKey
      | UpdateEnvironment
      | RestoreEnvironment
      | BatchRestoreEnvironments
      | UpdateSecret
      | UpdateSecretData
      | UpdateEnvironmentEnvFile
      | RotateSecretEnvelopeKey
      | RestoreSecret
      | BatchRestoreSecrets
      | UpdateFilesystemProvider
      | UpdateFilesystemProviderEncryptionKey
      | RotateFilesystemProviderEnvelopeKey
      | RefreshFilesystemProvider
      | TestFilesystemProvider
      | RestoreFilesystemProvider
      | BatchRestoreFilesystemProviders
      | UpdateSecretMapping
      | TestSecretMapping
      | UpdateSecretProvider
      | UpdateSecretProviderEncryptionKey
      | RotateSecretProviderEnvelopeKey
      | TestSecretProvider
      | RestoreSecretProvider
      | BatchRestoreSecretProviders
      | UpdateKeyProvider
      | UpdateKeyProviderEncryptionKey
      | RotateKeyProviderEnvelopeKey
      | TestKeyProvider
      | RestoreKeyProvider
      | BatchRestoreKeyProviders
      | RotateLoginProviderEnvelopeKey
      | UpdateEncryptionKey
      | InitializeEncryptionKey
      | UninitializeEncryptionKey
      | RotateEncryptionKey
      | RestoreEncryptionKey
      | BatchRestoreEncryptionKeys
      | UpdatePolicy
      | UpdateApiKey
      | UpdateSigningKey
      | RenewApiToken => LogOperation::Update,
    }
  }
}

pub fn router() -> Router {
  Router::new()
    .route("/", post(handler))
    .route("/{variant}", post(variant_handler))
    .layer(axum::middleware::from_fn(
      crate::auth::middleware::authenticate_request_with_tokens::<
        true,
      >,
    ))
}

// Every argument is an extractor.
#[allow(clippy::too_many_arguments)]
async fn variant_handler(
  client: Extension<Client>,
  ip: mogh_auth_server::request_ip::RequestIp,
  api_key: Option<Extension<ApiKeySession>>,
  token: Option<Extension<TokenSession>>,
  device_key: Option<Extension<DeviceSession>>,
  headers: axum::http::HeaderMap,
  Path(Variant { variant }): Path<Variant>,
  Json(params): Json<serde_json::Value>,
) -> mogh_error::Result<axum::response::Response> {
  let req: WriteRequest = serde_json::from_value(json!({
    "type": variant,
    "params": params,
  }))?;
  handler(client, ip, api_key, token, device_key, headers, Json(req))
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handler(
  Extension(client): Extension<Client>,
  mogh_auth_server::request_ip::RequestIp(ip): mogh_auth_server::request_ip::RequestIp,
  api_key: Option<Extension<ApiKeySession>>,
  token: Option<Extension<TokenSession>>,
  device_key: Option<Extension<DeviceSession>>,
  headers: axum::http::HeaderMap,
  Json(request): Json<WriteRequest>,
) -> mogh_error::Result<axum::response::Response> {
  // A request carrying its caller's trace context runs under a
  // span joined to it, see [crate::api::request_span].
  let span = crate::api::request_span(
    crate::api::traceparent(&client, &headers),
    || {
      let method: WriteRequestMethod = (&request).into();
      info_span!(
        parent: None,
        "WriteRequest",
        %method,
        client = %client
      )
    },
  );
  let res = tokio::spawn(
    dispatch(
      request,
      client,
      ip,
      api_key.map(|Extension(api_key)| api_key),
      token.map(|Extension(token)| token),
      device_key.map(|Extension(device_key)| device_key),
    )
    .instrument(span),
  )
  .await
  .context("failure in spawned task");

  res?
}

/// Transport-agnostic write dispatch: auditing, resolution, and
/// change-event publication for one request on behalf of an
/// authenticated client. The HTTP handler and the device websocket
/// both come through here, spawned so the write finishes even if
/// the client disconnects.
pub(crate) async fn dispatch(
  request: WriteRequest,
  client: Client,
  ip: std::net::IpAddr,
  api_key: Option<ApiKeySession>,
  token: Option<TokenSession>,
  device_key: Option<DeviceSession>,
) -> mogh_error::Result<axum::response::Response> {
  // An onboarding key exists to register its device and nothing
  // else, and a recovery key to recover its device, so everything
  // else is refused up front, like the read dispatcher's blanket
  // guard. The handlers gate this as well, but the batch writes
  // would answer an empty 200 [] instead of 403.
  match (&client, &request) {
    (Client::OnboardingKey(_), WriteRequest::CreateDevice(_))
    | (Client::RecoveryKey(..), WriteRequest::RecoverDevice(_)) => {}
    _ => {
      client.not_onboarding_key()?;
      client.not_recovery_key()?;
    }
  }

  let req_id = Ulid::generate();
  let method: WriteRequestMethod = (&request).into();

  info!("WRITE REQUEST {req_id} | METHOD: {method} | {client}",);

  let mut targets = request.audit_targets();
  if let Client::RecoveryKey(_, device) = &client {
    targets
      .extend(AuditTarget::id(LogTargetKind::Device, &device.id));
  }
  let operation = request.audit_operation();
  // The name of a row this request removes has to be taken now.
  if operation == LogOperation::Delete {
    audit::snapshot_names(&mut targets).await;
  }
  // Computed before the resolve: deletes need the rows still
  // present to narrow the events. Published only on success.
  // With no device connected there is nobody to notify, so the
  // resolution (which may query) is skipped entirely.
  let change_events = if crate::ws::registry::is_empty() {
    Vec::new()
  } else {
    crate::ws::events::change_events(&request).await
  };
  let res = request
    .resolve(&WriteArgs {
      client: client.clone(),
      ip,
      api_key,
      token,
      device_key,
    })
    .await
    .map_err(crate::db::sql::conflict_on_unique_violation);

  if res.is_ok() {
    crate::ws::events::publish_many(change_events);
  }

  if let Err(e) = &res {
    warn!(
      "WRITE REQUEST {req_id} | METHOD: {method} | ERROR: {:#}",
      e.error
    );
  }

  // A create's audit target is extracted from the request, which
  // only carries the name — the id exists only in the response.
  // Lift it out so the record targets the created resource by id.
  let res = match res {
    Ok(res) if operation == LogOperation::Create => {
      let (res, created) = lift_created_id(res).await;
      if let Some(id) = created {
        audit::attach_created_id(&mut targets, id);
      }
      Ok(res)
    }
    res => res,
  };

  audit::record(
    operation,
    method,
    &client,
    ip,
    targets,
    res.as_ref().err(),
  );

  res.map(|res| res.0)
}

/// Reads the created record's id out of a successful create
/// response — the top level `id`, or `created.id` for responses
/// nesting the record (CreateOnboardingKey) — and rebuilds the
/// response from the buffered bytes. Response bodies are
/// in-memory serialized json, so buffering is a copy, not a read.
async fn lift_created_id(
  res: Response,
) -> (Response, Option<uuid::Uuid>) {
  use axum::response::IntoResponse as _;
  let (parts, bytes) = match crate::api::buffer_response(res.0).await
  {
    Ok(buffered) => buffered,
    // Unreachable for in-memory bodies; the response cannot be
    // rebuilt without the bytes, so fail the request loudly.
    Err(e) => {
      error!("Failed to buffer create response body: {e:?}");
      return (
        Response(
          (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to buffer create response body",
          )
            .into_response(),
        ),
        None,
      );
    }
  };
  let id = serde_json::from_slice::<serde_json::Value>(&bytes)
    .ok()
    .and_then(|response| {
      let id = response
        .get("id")
        .or_else(|| response.get("created")?.get("id"))?
        .as_str()?;
      Some(uuid::Uuid::from_u128(decode_any(id)?))
    });
  (
    Response(axum::response::Response::from_parts(
      parts,
      axum::body::Body::from(bytes),
    )),
    id,
  )
}

#[cfg(test)]
mod tests {
  use axum::response::IntoResponse as _;
  use cicada_client::entities::typeid::encode;

  use super::*;

  /// 0 is "never expires", a sane millisecond timestamp converts,
  /// and a value chrono cannot represent is refused with 400
  /// rather than quietly becoming a never-expiring credential.
  #[test]
  fn expires_at_refuses_unrepresentable_timestamps() {
    assert_eq!(expires_at_from_millis(0).unwrap(), None);
    assert_eq!(
      expires_at_from_millis(1_700_000_000_000).unwrap(),
      Iso8601Timestamp::from_timestamp(1_700_000_000, 0)
    );
    for invalid in [u64::MAX, u64::MAX / 1_000, 1 << 60] {
      let err = expires_at_from_millis(invalid).unwrap_err();
      assert_eq!(err.status, StatusCode::BAD_REQUEST, "{invalid}");
    }
  }

  #[tokio::test]
  async fn lift_created_id_reads_flat_and_nested_ids() {
    // Top level id, and the body survives the round trip.
    let id = encode("sec", 42);
    let res = Response(
      Json(serde_json::json!({ "id": id, "name": "db-password" }))
        .into_response(),
    );
    let (res, created) = lift_created_id(res).await;
    assert_eq!(created, Some(uuid::Uuid::from_u128(42)));
    let bytes = axum::body::to_bytes(res.0.into_body(), usize::MAX)
      .await
      .unwrap();
    let body: serde_json::Value =
      serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body.get("name").unwrap(), "db-password");

    // Nested created.id (CreateOnboardingKey).
    let id = encode("obk", 7);
    let res = Response(
      Json(serde_json::json!({
        "private_key": "key",
        "created": { "id": id },
      }))
      .into_response(),
    );
    let (_, created) = lift_created_id(res).await;
    assert_eq!(created, Some(uuid::Uuid::from_u128(7)));

    // No id anywhere: nothing lifted.
    let res = Response(
      Json(serde_json::json!({ "ok": true })).into_response(),
    );
    let (_, created) = lift_created_id(res).await;
    assert_eq!(created, None);
  }
}
