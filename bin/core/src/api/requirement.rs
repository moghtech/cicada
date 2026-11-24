//! What each request needs of its client ([Requirement]), as
//! exhaustive matches: a new request does not compile until it
//! declares its requirement. The handlers check it; the request
//! spans carry it (`requires`), and the gate suites hold the two
//! together.

use cicada_client::{
  api::write::{
    UpdateDevice, UpdateEncryptionKey, UpdateEnvironment,
    UpdateFilesystem, UpdateNode, UpdateProvider, UpdateSecret,
    UpdateSecretMapping,
  },
  entities::{
    capability::Capability::{self, *},
    checkpoint::CheckpointTarget,
  },
};

use crate::{
  api::{read::ReadRequest, write::WriteRequest},
  permission::Requirement::{self, *},
};

/// [Requirement::Capability], as a function.
const fn needs(capability: Capability) -> Requirement {
  Requirement::Capability(capability)
}

impl std::fmt::Display for Requirement {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Requirement::Capability(capability) => capability.fmt(f),
      CheckpointList => f.write_str("file:list | secret:list"),
      CheckpointRead => f.write_str("file:read | secret:read"),
      OwnOr(capability) => write!(f, "own | {capability}"),
      ManagedGroups => f.write_str("any managed-group capability"),
      Admin => f.write_str("admin"),
      SelfService => f.write_str("self-service"),
      Open => f.write_str("open"),
    }
  }
}

impl WriteRequest {
  /// The [Requirement] of the request. A request setting fields
  /// that reach into another area (a key, a provider, a parent)
  /// needs that area's capability as well, which the handler
  /// checks.
  pub(crate) fn requirement(&self) -> Requirement {
    use WriteRequest::*;
    match self {
      // ==== USER ====
      CreateUser(_) => needs(UserCreate),
      UpdateUser(_) => needs(UserUpdate),
      // Reaches groups, not users: the handler checks each named group.
      AssignUserGroups(_) => needs(UserAssign),
      DeleteUser(_) | BatchDeleteUsers(_) => needs(UserDelete),
      EndUserSessions(request) if request.id.is_none() => SelfService,
      EndUserSessions(_) => OwnOr(UserSession),

      // ==== DEVICE ====
      // An onboarding key creates the device it onboards.
      CreateDevice(_) => needs(DeviceCreate),
      // `public_keys` take `device:credential`, the rest
      // `device:update`.
      UpdateDevice(request) => needs(device_update(request)[0]),
      AddDevicePublicKey(_) | RetireOtherDevicePublicKeys(_) => {
        SelfService
      }
      DeleteDevice(_) | BatchDeleteDevices(_) => needs(DeviceDelete),
      SendDeviceCommand(_) => needs(DeviceCommand),
      // A device reports its own runs: the handler refuses every
      // other client.
      ReportHookRun(_) => SelfService,

      // ==== ONBOARDING KEY ====
      CreateOnboardingKey(_) => needs(OnboardingKeyCreate),
      UpdateOnboardingKey(_) => needs(OnboardingKeyUpdate),
      DeleteOnboardingKey(_) | BatchDeleteOnboardingKeys(_) => {
        needs(OnboardingKeyDelete)
      }

      // ==== RECOVERY KEY ====
      CreateRecoveryKey(_)
      | DeleteRecoveryKey(_)
      | BatchDeleteRecoveryKeys(_) => needs(DeviceCredential),
      RecoverDevice(_) => SelfService,

      // ==== FILESYSTEM ====
      // A checkpoint retention other than 0 (or, on an update, a
      // clear) needs `checkpoint:delete` too (see
      // write::checkpoint::retention_removes), here and on the node,
      // environment and secret writes below.
      CreateFilesystem(_) => needs(FilesystemCreate),
      // The source fields need `filesystem:source`, a key
      // `encryption_key:attach`.
      UpdateFilesystem(request) => {
        needs(filesystem_update(request)[0])
      }
      DeleteFilesystem(_) | BatchDeleteFilesystems(_) => {
        needs(FilesystemDelete)
      }
      RestoreFilesystem(_) | BatchRestoreFilesystems(_) => {
        needs(FilesystemRestore)
      }
      RefreshFilesystem(_) => needs(FilesystemSource),

      // ==== NODE ====
      // A copy carrying a retention other than 0 needs
      // `checkpoint:delete` where it lands.
      CreateNode(_) | CopyNode(_) => needs(FileCreate),
      UpdateNode(request) => needs(node_update(request)[0]),
      UpdateNodeData(_)
      | UpdateNodeDataBytes(_)
      | RotateNodeEnvelopeKey(_) => needs(FileUpdate),
      // It reports the unchanged files, so it opens with the read.
      // What it changes needs `file:update`, what it adds
      // `file:create`, and `delete_unlisted` `file:delete`.
      SyncFilesystemFiles(_) => needs(FileRead),
      MoveNode(_) => needs(FileMove),
      DeleteNode(_) | BatchDeleteNodes(_) => needs(FileDelete),
      RestoreNode(_) | BatchRestoreNodes(_) => needs(FileRestore),

      // ==== CHECKPOINT ====
      UpdateCheckpoint(_)
      | UpdateCheckpointEncryptionKey(_)
      | RotateCheckpointEnvelopeKey(_) => needs(CheckpointUpdate),
      DeleteCheckpoint(_) | BatchDeleteCheckpoints(_) => {
        needs(CheckpointDelete)
      }

      // ==== ENVIRONMENT ====
      // A parent needs `environment:attach` on it, and `secret:read`
      // (on a create while implied access is on).
      CreateEnvironment(_) => needs(EnvironmentCreate),
      UpdateEnvironment(request) => {
        needs(environment_update(request)[0])
      }
      DeleteEnvironment(_) | BatchDeleteEnvironments(_) => {
        needs(EnvironmentDelete)
      }
      // While implied access is on, a restore also needs the read
      // its name grants (the naming rule); so do the filesystems'.
      RestoreEnvironment(_) | BatchRestoreEnvironments(_) => {
        needs(EnvironmentRestore)
      }

      // ==== SECRET ====
      CreateSecret(_) => needs(SecretCreate),
      // Moving a secret to another environment needs `secret:read`
      // there too, and `secret:create` in the new one.
      UpdateSecret(request) => needs(secret_update(request)[0]),
      UpdateSecretData(_) | RotateSecretEnvelopeKey(_) => {
        needs(SecretUpdate)
      }
      // It reports the unchanged secrets, so it opens with the
      // read. What it changes needs `secret:update`, what it adds
      // `secret:create`, and `delete_unlisted` `secret:delete`.
      UpdateEnvironmentEnvFile(_) => needs(SecretRead),
      DeleteSecret(_) | BatchDeleteSecrets(_) => needs(SecretDelete),
      RestoreSecret(_) | BatchRestoreSecrets(_) => {
        needs(SecretRestore)
      }

      // ==== SECRET MAPPING ====
      CreateSecretMapping(_) => needs(MappingCreate),
      UpdateSecretMapping(request) => {
        needs(mapping_update(request)[0])
      }
      // And `provider:attach` on the mapping's provider: the test
      // answers the names it serves.
      TestSecretMapping(_) => needs(MappingUpdate),
      DeleteSecretMapping(_) | BatchDeleteSecretMappings(_) => {
        needs(MappingDelete)
      }

      // ==== PROVIDER ====
      CreateProvider(_) => needs(ProviderCreate),
      // The connection fields take `provider:connect`, the rest
      // `provider:update`.
      UpdateProvider(request) => needs(provider_update(request)[0]),
      UpdateProviderEncryptionKey(_)
      | RotateProviderEnvelopeKey(_)
      | TestProvider(_)
      | TestRepository(_)
      | RefreshProvider(_) => needs(ProviderUpdate),
      DeleteProvider(_) | BatchDeleteProviders(_) => {
        needs(ProviderDelete)
      }
      RestoreProvider(_) | BatchRestoreProviders(_) => {
        needs(ProviderRestore)
      }

      // ==== LOGIN PROVIDER ====
      RotateLoginProviderEnvelopeKey(_) => Admin,

      // ==== TRUSTED ISSUER ====
      RotateTrustedIssuerEnvelopeKey(_) => Admin,

      // ==== ENCRYPTION KEY ====
      CreateEncryptionKey(_) => needs(EncryptionKeyCreate),
      UpdateEncryptionKey(request) => needs(key_update(request)[0]),
      InitializeEncryptionKey(_) => needs(EncryptionKeyInitialize),
      UninitializeEncryptionKey(_) => {
        needs(EncryptionKeyUninitialize)
      }
      // The target needs `encryption_key:attach`.
      RotateEncryptionKey(_) => needs(EncryptionKeyRotate),
      DeleteEncryptionKey(_) | BatchDeleteEncryptionKeys(_) => {
        needs(EncryptionKeyDelete)
      }
      RestoreEncryptionKey(_) | BatchRestoreEncryptionKeys(_) => {
        needs(EncryptionKeyRestore)
      }

      // ==== POLICY ====
      // Over the policy's groups, within the managed groups, and
      // granting nothing the client lacks.
      CreatePolicy(_) => needs(PolicyCreate),
      UpdatePolicy(_) => needs(PolicyUpdate),
      DeletePolicy(_) | BatchDeletePolicies(_) => needs(PolicyDelete),

      // ==== ROLE ====
      // An update also needs everything it adds to the policies
      // granting the role.
      CreateRole(_) => needs(RoleCreate),
      UpdateRole(_) | ResetRole(_) => needs(RoleUpdate),
      DeleteRole(_) | BatchDeleteRoles(_) => needs(RoleDelete),

      // ==== API KEY / SIGNING KEY ====
      UpdateApiKey(_)
      | BatchDeleteApiKeys(_)
      | UpdateSigningKey(_)
      | BatchDeleteSigningKeys(_) => OwnOr(UserCredential),

      // ==== API TOKEN ====
      CreateApiToken(_) | RenewApiToken(_) | RevokeApiToken(_) => {
        SelfService
      }
    }
  }
}

// The updates whose parts take different capabilities. A name is
// an address (mounts, paths, interpolation, the Vault API, WrapKey
// find things by it), so a rename takes `:rename`, a move to
// another parent or container `:move`; a source, a key's custody, a
// provider's connection and a device's credentials take their own;
// `:update` covers the rest. Each helper lists the capabilities of
// the parts a request sets, weightiest first (the request's declared
// requirement is the first), or `:update` for a request setting
// nothing. The handler requires one of them before its lookup, then
// checks each part on the record: a rename or a move by value (a
// name or parent sent unchanged is none), the others as sent.

/// The parts set, in the order given (weightiest first), else
/// `none` alone.
fn parts(
  parts: &[(bool, Capability)],
  none: Capability,
) -> Vec<Capability> {
  let set = parts
    .iter()
    .filter(|(sets, _)| *sets)
    .map(|(_, capability)| *capability)
    .collect::<Vec<_>>();
  if set.is_empty() { vec![none] } else { set }
}

/// The capabilities of the parts an UpdateNode sets.
/// A checkpoint retention other than 0, or its clear, is a part of
/// the update capability's, and takes `checkpoint:delete` as well,
/// which the handler checks where the target's checkpoints are
/// deleted.
pub(crate) fn node_update(request: &UpdateNode) -> Vec<Capability> {
  parts(
    &[
      (
        request.perm.is_some()
          || request.checkpointing.is_some()
          || request.checkpoint_retention.is_some()
          || request.clear_checkpoint_retention.is_some()
          || request.interpolation.is_some(),
        FileUpdate,
      ),
      (request.parent.is_some(), FileMove),
      (request.name.is_some(), FileRename),
    ],
    FileUpdate,
  )
}

/// The capabilities of the parts an UpdateEnvironment sets.
/// A checkpoint retention other than 0, or its clear, is a part of
/// the update capability's, and takes `checkpoint:delete` as well,
/// which the handler checks where the target's checkpoints are
/// deleted.
pub(crate) fn environment_update(
  request: &UpdateEnvironment,
) -> Vec<Capability> {
  parts(
    &[
      (
        request.description.is_some()
          || request.checkpoint_retention.is_some()
          || request.clear_checkpoint_retention.is_some()
          || request.encryption_key.is_some(),
        EnvironmentUpdate,
      ),
      (request.parent.is_some(), EnvironmentMove),
      (request.name.is_some(), EnvironmentRename),
    ],
    EnvironmentUpdate,
  )
}

/// The capabilities of the parts an UpdateFilesystem sets.
/// A checkpoint retention other than 0, or its clear, is a part of
/// the update capability's, and takes `checkpoint:delete` as well,
/// which the handler checks where the target's checkpoints are
/// deleted.
pub(crate) fn filesystem_update(
  request: &UpdateFilesystem,
) -> Vec<Capability> {
  parts(
    &[
      (
        request.checkpointing.is_some()
          || request.checkpoint_retention.is_some()
          || request.clear_checkpoint_retention.is_some()
          || request.interpolation.is_some()
          || request.encryption_key.is_some(),
        FilesystemUpdate,
      ),
      (
        request.provider.is_some()
          || request.repo.is_some()
          || request.git_ref.is_some()
          || request.subpath.is_some()
          || request.clear_source.is_some()
          || request.source_environments.is_some(),
        FilesystemSource,
      ),
      (request.name.is_some(), FilesystemRename),
    ],
    FilesystemUpdate,
  )
}

/// The capabilities of the parts an UpdateSecret sets.
/// A checkpoint retention other than 0, or its clear, is a part of
/// the update capability's, and takes `checkpoint:delete` as well,
/// which the handler checks where the target's checkpoints are
/// deleted.
pub(crate) fn secret_update(
  request: &UpdateSecret,
) -> Vec<Capability> {
  parts(
    &[
      (
        request.description.is_some()
          || request.checkpoint_retention.is_some()
          || request.clear_checkpoint_retention.is_some(),
        SecretUpdate,
      ),
      (request.environment.is_some(), SecretMove),
      (request.name.is_some(), SecretRename),
    ],
    SecretUpdate,
  )
}

/// The capabilities of the parts an UpdateEncryptionKey sets: a move
/// to another provider, and new parts for a Split key, are the key's
/// custody.
pub(crate) fn key_update(
  request: &UpdateEncryptionKey,
) -> Vec<Capability> {
  parts(
    &[
      (
        request.path.is_some()
          || request.default.is_some()
          || request.app.is_some()
          || request.kms.is_some()
          || request.cipher.is_some(),
        EncryptionKeyUpdate,
      ),
      (
        request.provider.is_some() || request.parts.is_some(),
        EncryptionKeyCustody,
      ),
      (request.name.is_some(), EncryptionKeyRename),
    ],
    EncryptionKeyUpdate,
  )
}

/// The capabilities of the parts an UpdateProvider sets. The
/// connection (endpoints, credential, certificate, Vault namespace
/// and mounts, role, federation, project) is `provider:connect`; the
/// name, cache and poll interval and the credential's key are
/// `provider:update`.
pub(crate) fn provider_update(
  request: &UpdateProvider,
) -> Vec<Capability> {
  parts(
    &[
      (
        request.name.is_some()
          || request.cache_ttl_secs.is_some()
          || request.poll_interval_secs.is_some()
          || request.encryption_key.is_some(),
        ProviderUpdate,
      ),
      (
        request.endpoint.is_some()
          || request.auth_endpoint.is_some()
          || request.credential_id.is_some()
          || request.namespace.is_some()
          || request.kv_mount.is_some()
          || request.auth_mount.is_some()
          || request.role.is_some()
          || request.credential.is_some()
          || request.certificate.is_some()
          || request.certificate_key.is_some()
          || request.token_path.is_some()
          || request.certificate_path.is_some()
          || request.certificate_key_path.is_some()
          || request.federation_idp.is_some()
          || request.federation_protocol.is_some()
          || request.project_id.is_some()
          || request.jwt_path.is_some()
          || request.clear_credential.is_some(),
        ProviderConnect,
      ),
    ],
    ProviderUpdate,
  )
}

/// The capabilities of the parts an UpdateDevice sets: new public
/// keys are `device:credential`.
pub(crate) fn device_update(
  request: &UpdateDevice,
) -> Vec<Capability> {
  parts(
    &[
      (
        request.name.is_some()
          || request.enabled.is_some()
          || request.groups.is_some()
          || request.cidr_whitelist.is_some()
          || request.key_max_age_secs.is_some()
          || request.delete_after_disconnect_secs.is_some(),
        DeviceUpdate,
      ),
      (request.public_keys.is_some(), DeviceCredential),
    ],
    DeviceUpdate,
  )
}

/// The capabilities of the parts an UpdateSecretMapping sets. A
/// mapping's name is a label: renaming one is `mapping:update`.
pub(crate) fn mapping_update(
  request: &UpdateSecretMapping,
) -> Vec<Capability> {
  parts(
    &[
      (
        request.name.is_some()
          || request.provider.is_some()
          || request.position.is_some()
          || request.mode.is_some()
          || request.path.is_some()
          || request.field.is_some(),
        MappingUpdate,
      ),
      (request.environment.is_some(), MappingMove),
    ],
    MappingUpdate,
  )
}

impl ReadRequest {
  /// The [Requirement] of the request.
  pub(crate) fn requirement(&self) -> Requirement {
    use ReadRequest::*;
    match self {
      GetVersion(_) | GetCoreInfo(_) => Open,
      // The own username needs nothing.
      GetUsername(_) => OwnOr(UserList),
      // Each within what the client's other capabilities show.
      Search(_) => needs(SearchRead),
      GetCounts(_) => needs(CountRead),
      GetHealth(_) => needs(HealthRead),
      ListArchive(_) => needs(ArchiveList),

      // ==== GROUP ====
      ListGroups(_) => ManagedGroups,

      // ==== USER ====
      ListUsers(_) | GetUser(_) => needs(UserRead),
      ListGroupMembers(_) => needs(UserAssign),

      // ==== DEVICE ====
      // The public keys need `device:read`: cleared without it, and
      // the recovery keys and hook runs are its own reads.
      ListDevices(_) | GetDevice(_) => needs(DeviceList),
      ListRecoveryKeys(_) | ListHookRuns(_) => needs(DeviceRead),
      GetDevicePublicKeyInfo(_) => SelfService,

      // ==== ONBOARDING KEY ====
      // The public key needs `onboarding_key:read`: cleared without
      // it.
      ListOnboardingKeys(_) | GetOnboardingKey(_) => {
        needs(OnboardingKeyList)
      }

      // ==== POLICY ====
      ListPolicies(_) | GetPolicy(_) => needs(PolicyRead),

      // ==== ROLE ====
      ListRoles(_) | GetRole(_) => needs(RoleRead),
      ListCapabilities(_) => Open,
      GetMyAccess(_) => SelfService,
      // The principal's read reaching it (`user:read` / `device:read`)
      // and, for an explanation, the target's list as well.
      GetEffectiveAccess(_) | ExplainAccess(_) => needs(PolicyRead),

      // ==== FILESYSTEM ====
      ListFilesystems(_)
      | ListArchivedFilesystems(_)
      | GetFilesystem(_) => needs(FilesystemList),

      // ==== NODE ====
      // Interpolating a size or contents needs `secret:read` on each
      // environment as well, and a file's interpolated size
      // `file:read` on the file (checked once it is found).
      ListNodes(_)
      | GetNodeInfo(_)
      | FindNodeMetadata(_)
      | FindNodeMetadataWithPath(_)
      | ListArchivedNodes(_) => needs(FileList),
      GetNode(_)
      | FindNode(_)
      | FindNodeWithPath(_)
      | GetFilesystemFiles(_) => needs(FileRead),

      // ==== CHECKPOINT ====
      ListCheckpoints(request) => match request.target {
        CheckpointTarget::Node(_) => needs(FileList),
        CheckpointTarget::Secret(_) => needs(SecretList),
      },
      GetCheckpointInfo(_) => CheckpointList,
      GetCheckpoint(_) => CheckpointRead,

      // ==== ENVIRONMENT ====
      ListEnvironments(_)
      | ListArchivedEnvironments(_)
      | GetEnvironment(_) => needs(EnvironmentList),

      // ==== SECRET ====
      ListSecrets(_) | GetSecretInfo(_) | ListArchivedSecrets(_) => {
        needs(SecretList)
      }
      GetSecret(_)
      | FindSecret(_)
      | GetEnvironmentEnvFile(_)
      | GetEnvironmentSecrets(_)
      | GetEnvironmentsFingerprint(_) => needs(SecretRead),

      // ==== SECRET MAPPING ====
      ListSecretMappings(_) | GetSecretMapping(_) => {
        needs(MappingList)
      }

      // ==== PROVIDER ====
      // Full records need `provider:read`; the rest come redacted.
      ListProviders(_) | GetProvider(_) => needs(ProviderList),
      ListArchivedProviders(_) => needs(ProviderRead),

      // ==== LOGIN PROVIDER / TRUSTED ISSUER ====
      ListLoginProviders(_) | ListTrustedIssuers(_) => Admin,
      // For binding onboarding keys: the bound key's name only where
      // the client sees the key.
      ListTrustedIssuerRules(_) => needs(OnboardingKeyList),

      // ==== ENCRYPTION KEY ====
      // Full records need `encryption_key:read`; the rest come
      // redacted to names and status.
      ListEncryptionKeys(_) | GetEncryptionKey(_) => {
        needs(EncryptionKeyList)
      }
      ListArchivedEncryptionKeys(_) | GetEncryptionKeyUsage(_) => {
        needs(EncryptionKeyRead)
      }
      WrapKey(_) | UnwrapKey(_) => needs(EncryptionKeyWrap),

      // ==== API KEY / SIGNING KEY / API TOKEN ====
      ListApiKeys(_) | ListSigningKeys(_) | ListApiTokens(_)
      | GetApiTokenInfo(_) => SelfService,

      // ==== LOG ====
      ListLogs(_) | GetActivity(_) => needs(LogRead),
    }
  }
}

// Every request gated here lists 403 in its OpenAPI responses.
#[cfg(test)]
mod openapi;
