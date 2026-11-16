use cicada_client::{
  api::{write::*, ws::DeviceCommand},
  entities::{
    CheckpointingMode,
    checkpoint::CheckpointId,
    device::DeviceId,
    encryption_key::{EncryptionKeyId, EncryptionKeyKind},
    filesystem::FilesystemId,
    login_provider::LoginProviderId,
    node::NodeId,
    onboarding_key::OnboardingKeyId,
    policy::PolicyId,
    provider::{ProviderId, ProviderKind},
    recovery_key::RecoveryKeyId,
    secret_mapping::{SecretMappingId, SecretMappingMode},
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;
use strum::IntoEnumIterator as _;

use super::*;
use crate::{
  api::write::{WriteRequest, WriteRequestMethod},
  auth::middleware::Client,
};

/// What a write request checks before it touches any row.
enum Gate {
  /// `client.require(capability)` first thing, for a capability a
  /// device never holds (CreateDevice: `not_device()` first, and the
  /// requirement on users alone, which lets onboarding keys through
  /// as well): a user whose policies grant the secret and file
  /// capabilities alone and a device get 403 before any lookup.
  /// Carries a request whose ids do not exist, and whose create
  /// bodies name `gatecheck-*` rows.
  Gated(WriteRequest),
  /// `admin_only()` first thing: a manager (every capability, on
  /// every scope) gets 403 too.
  Admin(WriteRequest),
  /// Gated by the caller's scope (filesystem / secret permission),
  /// its own session (device keys, api tokens, recovery), its
  /// ownership (api keys) or, for UpdateFilesystem, conditionally
  /// on the fields it changes. Covered by their own suites
  /// (guards, archive, devices, tokens, recovery keys and
  /// [filesystem_update_gate_suite]).
  Other,
}

/// The gate of every write request, as an exhaustive match: a new
/// request fails to compile here until it is classified, and a
/// gated one must bring a request for [admin_gate_suite] to send.
fn gate(method: WriteRequestMethod) -> Gate {
  use Gate::{Admin, Gated, Other};
  use WriteRequest as R;
  use WriteRequestMethod as M;

  // No id below exists: the gate must fire before the lookup
  // would 404 (a 404 would be an existence oracle).
  let checkpoint = || CheckpointId::from_u128(1);
  let device = || DeviceId::from_u128(1);
  let key = || EncryptionKeyId::from_u128(1);
  let environment = || EnvironmentId::from_u128(1);
  let filesystem = || FilesystemId::from_u128(1);
  let fs_provider = || ProviderId::from_u128(1);
  let login_provider = || LoginProviderId::from_u128(1);
  let onboarding_key = || OnboardingKeyId::from_u128(1);
  let policy = || PolicyId::from_u128(1);
  let role = || cicada_client::entities::role::RoleId::from_u128(1);
  let recovery_key = || RecoveryKeyId::from_u128(1);
  let mapping = || SecretMappingId::from_u128(1);
  let secret_provider = || ProviderId::from_u128(1);
  let user = || UserId::from_u128(1);
  let name = |name: &str| format!("gatecheck-{name}");

  match method {
    // ==== USER ====
    M::CreateUser => Gated(R::CreateUser(CreateUser {
      username: name("user"),
      password: None,
      avatar: None,
      enabled: true,
      groups: Some(vec![name("group")]),
      admin: Some(true),
      cidr_whitelist: None,
    })),
    M::UpdateUser => Gated(R::UpdateUser(UpdateUser {
      id: user(),
      username: Some(name("renamed-user")),
      enabled: None,
      groups: None,
      admin: Some(true),
      cidr_whitelist: None,
    })),
    M::AssignUserGroups => {
      Gated(R::AssignUserGroups(AssignUserGroups {
        user: user().to_string(),
        add: vec![name("ops")],
        remove: Vec::new(),
      }))
    }
    M::DeleteUser => Gated(R::DeleteUser(DeleteUser { id: user() })),
    // A user's own sessions are theirs to end: covered by
    // end_user_sessions_suite.
    M::EndUserSessions => Other,
    M::BatchDeleteUsers => {
      Gated(R::BatchDeleteUsers(BatchDeleteUsers {
        ids: vec![user()],
      }))
    }

    // ==== DEVICE ====
    M::CreateDevice => Gated(R::CreateDevice(CreateDevice {
      name: name("device"),
      public_keys: vec![test_public_key(&name("device-pk"))],
      enabled: true,
      groups: vec![name("group")],
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    })),
    M::UpdateDevice => Gated(R::UpdateDevice(UpdateDevice {
      id: device(),
      name: Some(name("renamed-device")),
      public_keys: None,
      enabled: None,
      groups: Some(vec![name("group")]),
      cidr_whitelist: None,
      key_max_age_secs: None,
      delete_after_disconnect_secs: None,
    })),
    M::DeleteDevice => {
      Gated(R::DeleteDevice(DeleteDevice { id: device() }))
    }
    M::BatchDeleteDevices => {
      Gated(R::BatchDeleteDevices(BatchDeleteDevices {
        ids: vec![device()],
      }))
    }
    M::SendDeviceCommand => {
      Gated(R::SendDeviceCommand(SendDeviceCommand {
        device: device(),
        command: DeviceCommand::RotateKey {},
      }))
    }
    // The device's own session (hook_runs_suite covers the
    // device-only gate of ReportHookRun).
    M::AddDevicePublicKey
    | M::RetireOtherDevicePublicKeys
    | M::ReportHookRun => Other,

    // ==== ONBOARDING KEY ====
    M::CreateOnboardingKey => {
      Gated(R::CreateOnboardingKey(CreateOnboardingKey {
        name: name("onboarding-key"),
        private_key: None,
        enabled: true,
        expires: 0,
        device_key_max_age_secs: 0,
        groups: Some(vec![name("group")]),
        cidr_whitelist: None,
        device_delete_after_disconnect_secs: 0,
        issuer_id: None,
        rule_id: None,
      }))
    }
    M::UpdateOnboardingKey => {
      Gated(R::UpdateOnboardingKey(UpdateOnboardingKey {
        id: onboarding_key(),
        name: Some(name("renamed-onboarding-key")),
        public_key: None,
        enabled: None,
        groups: None,
        cidr_whitelist: None,
        device_key_max_age_secs: None,
        device_delete_after_disconnect_secs: None,
        issuer_id: None,
        rule_id: None,
      }))
    }
    M::DeleteOnboardingKey => {
      Gated(R::DeleteOnboardingKey(DeleteOnboardingKey {
        id: onboarding_key(),
      }))
    }
    M::BatchDeleteOnboardingKeys => {
      Gated(R::BatchDeleteOnboardingKeys(BatchDeleteOnboardingKeys {
        ids: vec![onboarding_key()],
      }))
    }

    // ==== RECOVERY KEY ====
    M::CreateRecoveryKey => {
      Gated(R::CreateRecoveryKey(CreateRecoveryKey {
        device: device(),
        expires: 0,
      }))
    }
    M::DeleteRecoveryKey => {
      Gated(R::DeleteRecoveryKey(DeleteRecoveryKey {
        id: recovery_key(),
      }))
    }
    M::BatchDeleteRecoveryKeys => {
      Gated(R::BatchDeleteRecoveryKeys(BatchDeleteRecoveryKeys {
        ids: vec![recovery_key()],
      }))
    }
    // The recovery key's own session.
    M::RecoverDevice => Other,

    // ==== FILESYSTEM ====
    M::CreateFilesystem => {
      Gated(R::CreateFilesystem(filesystem_body(&name("fs"))))
    }
    M::RefreshFilesystem => {
      Gated(R::RefreshFilesystem(RefreshFilesystem {
        id: filesystem(),
      }))
    }
    // Conditional (a part's capability: settings, the source, the
    // name, the key), see [filesystem_update_gate_suite].
    M::UpdateFilesystem => Other,
    M::DeleteFilesystem => {
      Gated(R::DeleteFilesystem(DeleteFilesystem {
        id: filesystem(),
      }))
    }
    M::BatchDeleteFilesystems => {
      Gated(R::BatchDeleteFilesystems(BatchDeleteFilesystems {
        ids: vec![filesystem()],
      }))
    }
    M::RestoreFilesystem => {
      Gated(R::RestoreFilesystem(RestoreFilesystem {
        id: filesystem(),
      }))
    }
    M::BatchRestoreFilesystems => {
      Gated(R::BatchRestoreFilesystems(BatchRestoreFilesystems {
        ids: vec![filesystem()],
      }))
    }

    // ==== NODE ==== (filesystem permission)
    M::CreateNode
    | M::UpdateNode
    | M::UpdateNodeData
    | M::UpdateNodeDataBytes
    | M::SyncFilesystemFiles
    | M::RotateNodeEnvelopeKey
    | M::MoveNode
    | M::CopyNode
    | M::DeleteNode
    | M::BatchDeleteNodes
    | M::RestoreNode
    | M::BatchRestoreNodes => Other,

    // ==== CHECKPOINT ====
    M::UpdateCheckpoint => {
      Gated(R::UpdateCheckpoint(UpdateCheckpoint {
        id: checkpoint(),
        name: Some(name("checkpoint")),
        description: None,
      }))
    }
    M::UpdateCheckpointEncryptionKey => {
      Gated(R::UpdateCheckpointEncryptionKey(
        UpdateCheckpointEncryptionKey {
          id: checkpoint(),
          encryption_key: key(),
        },
      ))
    }
    M::RotateCheckpointEnvelopeKey => {
      Gated(R::RotateCheckpointEnvelopeKey(
        RotateCheckpointEnvelopeKey { id: checkpoint() },
      ))
    }
    M::DeleteCheckpoint => {
      Gated(R::DeleteCheckpoint(DeleteCheckpoint {
        id: checkpoint(),
      }))
    }
    M::BatchDeleteCheckpoints => {
      Gated(R::BatchDeleteCheckpoints(BatchDeleteCheckpoints {
        ids: vec![checkpoint()],
      }))
    }

    // ==== ENVIRONMENT ====
    M::CreateEnvironment => {
      Gated(R::CreateEnvironment(CreateEnvironment { checkpoint_retention: None,
        name: name("env"),
        parent: None,
        description: String::new(),
        encryption_key: None,
      }))
    }
    M::UpdateEnvironment => {
      Gated(R::UpdateEnvironment(UpdateEnvironment { checkpoint_retention: None, clear_checkpoint_retention: None,
        id: environment(),
        name: Some(name("renamed-env")),
        parent: None,
        description: None,
        encryption_key: None,
      }))
    }
    M::DeleteEnvironment => {
      Gated(R::DeleteEnvironment(DeleteEnvironment {
        id: environment(),
      }))
    }
    M::BatchDeleteEnvironments => {
      Gated(R::BatchDeleteEnvironments(BatchDeleteEnvironments {
        ids: vec![environment()],
      }))
    }
    M::RestoreEnvironment => {
      Gated(R::RestoreEnvironment(RestoreEnvironment {
        id: environment(),
      }))
    }
    M::BatchRestoreEnvironments => {
      Gated(R::BatchRestoreEnvironments(BatchRestoreEnvironments {
        ids: vec![environment()],
      }))
    }

    // ==== SECRET ==== (environment secret permission)
    M::CreateSecret
    | M::UpdateSecret
    | M::UpdateSecretData
    | M::UpdateEnvironmentEnvFile
    | M::RotateSecretEnvelopeKey
    | M::DeleteSecret
    | M::BatchDeleteSecrets
    | M::RestoreSecret
    | M::BatchRestoreSecrets => Other,

    // ==== PROVIDER ====
    M::CreateProvider => Gated(R::CreateProvider(CreateProvider {
      kms_id: None,
      auth_endpoint: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      cache_ttl_secs: None,
      credential_id: None,
      name: name("fp"),
      kind: ProviderKind::Git,
      endpoint: String::from("https://git.gatecheck.invalid"),
      poll_interval_secs: None,
      credential: None,
      encryption_key: None,
      token_path: None,
      jwt_path: None,
    })),
    M::UpdateProvider => Gated(R::UpdateProvider(UpdateProvider {
      auth_endpoint: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      cache_ttl_secs: None,
      credential_id: None,
      id: fs_provider(),
      name: Some(name("renamed-fp")),
      endpoint: None,
      poll_interval_secs: None,
      credential: None,
      encryption_key: None,
      token_path: None,
      clear_credential: None,
      jwt_path: None,
    })),
    M::UpdateProviderEncryptionKey => Gated(
      R::UpdateProviderEncryptionKey(UpdateProviderEncryptionKey {
        id: fs_provider(),
        encryption_key: key(),
      }),
    ),
    M::RotateProviderEnvelopeKey => {
      Gated(R::RotateProviderEnvelopeKey(RotateProviderEnvelopeKey {
        id: fs_provider(),
      }))
    }
    M::RefreshProvider => {
      Gated(R::RefreshProvider(RefreshProvider { id: fs_provider() }))
    }
    M::TestRepository => Gated(R::TestRepository(TestRepository {
      provider: fs_provider(),
      repo: String::from("org/repo"),
    })),
    M::TestProvider => {
      Gated(R::TestProvider(TestProvider { id: fs_provider() }))
    }
    M::DeleteProvider => {
      Gated(R::DeleteProvider(DeleteProvider { id: fs_provider() }))
    }
    M::BatchDeleteProviders => {
      Gated(R::BatchDeleteProviders(BatchDeleteProviders {
        ids: vec![fs_provider()],
      }))
    }
    M::RestoreProvider => {
      Gated(R::RestoreProvider(RestoreProvider { id: fs_provider() }))
    }
    M::BatchRestoreProviders => {
      Gated(R::BatchRestoreProviders(BatchRestoreProviders {
        ids: vec![fs_provider()],
      }))
    }

    // ==== SECRET MAPPING ====
    M::CreateSecretMapping => {
      Gated(R::CreateSecretMapping(CreateSecretMapping {
        name: name("mapping"),
        environment: environment(),
        provider: secret_provider(),
        position: None,
        mode: Some(SecretMappingMode::Map),
        path: Some(String::from("kv/gatecheck")),
        field: None,
      }))
    }
    M::UpdateSecretMapping => {
      Gated(R::UpdateSecretMapping(UpdateSecretMapping {
        id: mapping(),
        name: None,
        environment: None,
        provider: None,
        position: None,
        mode: None,
        path: Some(String::from("kv/elsewhere")),
        field: None,
      }))
    }
    M::TestSecretMapping => {
      Gated(R::TestSecretMapping(TestSecretMapping { id: mapping() }))
    }
    M::DeleteSecretMapping => {
      Gated(R::DeleteSecretMapping(DeleteSecretMapping {
        id: mapping(),
      }))
    }
    M::BatchDeleteSecretMappings => {
      Gated(R::BatchDeleteSecretMappings(BatchDeleteSecretMappings {
        ids: vec![mapping()],
      }))
    }

    // ==== LOGIN PROVIDER ====
    M::RotateLoginProviderEnvelopeKey => {
      Admin(R::RotateLoginProviderEnvelopeKey(
        RotateLoginProviderEnvelopeKey {
          id: login_provider(),
        },
      ))
    }

    // ==== TRUSTED ISSUER ====
    M::RotateTrustedIssuerEnvelopeKey => {
      Admin(R::RotateTrustedIssuerEnvelopeKey(
        RotateTrustedIssuerEnvelopeKey {
          id:
            cicada_client::entities::trusted_issuer::TrustedIssuerId::from_u128(
              1,
            ),
        },
      ))
    }

    // ==== ENCRYPTION KEY ====
    M::CreateEncryptionKey => {
      Gated(R::CreateEncryptionKey(CreateEncryptionKey {
        kms: false,
        name: name("key"),
        kind: EncryptionKeyKind::Memory,
        key: None,
        path: None,
        provider: None,
        key_id: None,
        default: true,
        app: false,
        cipher: None,
        parts: Vec::new(),
      }))
    }
    M::UpdateEncryptionKey => {
      Gated(R::UpdateEncryptionKey(UpdateEncryptionKey {
        kms: None,
        id: key(),
        name: Some(name("renamed-key")),
        path: None,
        provider: None,
        default: Some(true),
        app: None,
        cipher: None,
        parts: None,
      }))
    }
    M::InitializeEncryptionKey => {
      Gated(R::InitializeEncryptionKey(InitializeEncryptionKey {
        id: key(),
        key: String::from("gatecheck-not-a-key"),
      }))
    }
    M::UninitializeEncryptionKey => {
      Gated(R::UninitializeEncryptionKey(UninitializeEncryptionKey {
        id: key(),
      }))
    }
    M::RotateEncryptionKey => {
      Gated(R::RotateEncryptionKey(RotateEncryptionKey {
        from: key(),
        to: EncryptionKeyId::from_u128(2),
      }))
    }
    M::DeleteEncryptionKey => {
      Gated(R::DeleteEncryptionKey(DeleteEncryptionKey { id: key() }))
    }
    M::BatchDeleteEncryptionKeys => {
      Gated(R::BatchDeleteEncryptionKeys(BatchDeleteEncryptionKeys {
        ids: vec![key()],
      }))
    }
    M::RestoreEncryptionKey => {
      Gated(R::RestoreEncryptionKey(RestoreEncryptionKey {
        id: key(),
      }))
    }
    M::BatchRestoreEncryptionKeys => {
      Gated(R::BatchRestoreEncryptionKeys(
        BatchRestoreEncryptionKeys { ids: vec![key()] },
      ))
    }

    // ==== POLICY ====
    // The worst case: a policy granting its own group everything.
    M::CreatePolicy => Gated(R::CreatePolicy(CreatePolicy {
      name: name("policy"),
      enabled: true,
      groups: Some(vec![name("group")]),
      roles: Some(vec![String::from("writer")]),
      capabilities: Some(vec![
        Capability::SecretPurge,
        Capability::FilePurge,
        Capability::EncryptionKeyWrap,
      ]),
      environments: scope_all(),
      filesystems: scope_all(),
      encryption_keys: scope_all(),
      providers: Default::default(),
      managed_groups: Default::default(),
    })),
    M::UpdatePolicy => Gated(R::UpdatePolicy(UpdatePolicy {
      id: policy(),
      name: None,
      enabled: Some(true),
      groups: Some(vec![name("group")]),
      roles: Some(vec![String::from("writer")]),
      capabilities: None,
      environments: scope_all(),
      filesystems: scope_all(),
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })),
    M::DeletePolicy => {
      Gated(R::DeletePolicy(DeletePolicy { id: policy() }))
    }
    M::BatchDeletePolicies => {
      Gated(R::BatchDeletePolicies(BatchDeletePolicies {
        ids: vec![policy()],
      }))
    }

    // ==== ROLE ====
    M::CreateRole => Gated(R::CreateRole(CreateRole {
      name: name("role"),
      description: String::new(),
      capabilities: Vec::new(),
    })),
    M::UpdateRole => Gated(R::UpdateRole(UpdateRole {
      id: role(),
      name: None,
      description: Some(name("role")),
      capabilities: None,
    })),
    M::ResetRole => Gated(R::ResetRole(ResetRole { id: role() })),
    M::DeleteRole => Gated(R::DeleteRole(DeleteRole { id: role() })),
    M::BatchDeleteRoles => {
      Gated(R::BatchDeleteRoles(BatchDeleteRoles {
        ids: vec![role()],
      }))
    }

    // ==== API KEY ==== (the owner or an admin, see auth.rs)
    M::UpdateApiKey | M::BatchDeleteApiKeys => Other,
    M::UpdateSigningKey | M::BatchDeleteSigningKeys => Other,

    // ==== API TOKEN ==== (the api key / token session itself)
    M::CreateApiToken | M::RenewApiToken | M::RevokeApiToken => Other,
  }
}

/// The request [admin_gate_suite] sends the holder of a gated
/// write's capability: the walk's request, a create's name emptied.
/// The holder passes the gate and the create is refused by the name
/// rule right after it (400, with a `true` here), so the walk writes
/// no row whatever the instance holds (a usable default key, say).
/// A user create also leaves out the admin flag, which only an admin
/// grants (its own rule, see the guards suite).
fn holder_request(request: WriteRequest) -> (WriteRequest, bool) {
  use WriteRequest as R;
  let request = match request {
    R::CreateUser(create) => R::CreateUser(CreateUser {
      username: String::new(),
      admin: None,
      ..create
    }),
    R::CreateDevice(create) => R::CreateDevice(CreateDevice {
      name: String::new(),
      ..create
    }),
    R::CreateOnboardingKey(create) => {
      R::CreateOnboardingKey(CreateOnboardingKey {
        name: String::new(),
        ..create
      })
    }
    R::CreateFilesystem(create) => {
      R::CreateFilesystem(CreateFilesystem {
        name: String::new(),
        ..create
      })
    }
    R::CreateEnvironment(create) => {
      R::CreateEnvironment(CreateEnvironment {
        name: String::new(),
        ..create
      })
    }
    R::CreateProvider(create) => R::CreateProvider(CreateProvider {
      name: String::new(),
      ..create
    }),
    R::CreateEncryptionKey(create) => {
      R::CreateEncryptionKey(CreateEncryptionKey {
        name: String::new(),
        ..create
      })
    }
    R::CreatePolicy(create) => R::CreatePolicy(CreatePolicy {
      name: String::new(),
      ..create
    }),
    R::CreateRole(create) => R::CreateRole(CreateRole {
      name: String::new(),
      ..create
    }),
    // The other creates name an id that does not exist (a device,
    // an environment): refused after the gate, nothing written.
    other => return (other, false),
  };
  (request, true)
}

/// Every gated write, walked from [WriteRequestMethod] and
/// classified by [gate]: refused (403) for a user without the
/// capability and for a device — even when a policy grants their
/// group every filesystem and environment with write — and, for the
/// root ones, for a manager. The refusal comes before any lookup
/// (none of the ids exist, a 404 would be an existence oracle), and
/// none of the create bodies left a row behind. The other side of
/// each gate: a manager (every capability, on every scope) passes
/// the capability gates ([holder_request]), an admin the root ones.
pub(super) async fn admin_gate_suite() {
  // Scope must not stand in for admin: the refused clients hold a
  // policy granting everything, with write.
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("admin-gate-all-policy"),
    enabled: true,
    groups: Some(vec![String::from("admin-gate-group")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretRead,
      Capability::SecretCreate,
      Capability::SecretUpdate,
      Capability::SecretDelete,
      Capability::SecretRestore,
      Capability::FileRead,
      Capability::FileCreate,
      Capability::FileUpdate,
      Capability::FileMove,
      Capability::FileDelete,
      Capability::FileRestore,
    ]),
    environments: scope_all(),
    filesystems: scope_all(),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let user = user_client(
    "admin-gate-user",
    false,
    vec![String::from("admin-gate-group")],
  )
  .await;
  let manager = manager_client("admin-gate-manager").await;
  let admin = admin_client("admin-gate-admin").await;
  let device = Client::Device(
    query::device::create_device(CreateDevice {
      name: String::from("admin-gate-device"),
      public_keys: vec![test_public_key("admin-gate-device-pk")],
      enabled: true,
      groups: vec![String::from("admin-gate-group")],
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    })
    .await
    .unwrap(),
  );

  let refuse = async |request: &WriteRequest,
                      label,
                      client: &Client| {
    let method: WriteRequestMethod = request.into();
    match request.clone().resolve(&write_args(client.clone())).await {
      Ok(_) => panic!("{method} must refuse a {label}"),
      Err(e) => {
        assert_eq!(
          e.status,
          StatusCode::FORBIDDEN,
          "{method} as {label}"
        )
      }
    }
  };

  // What the holder gets: never the gate's 403 (the ids do not
  // exist, so a lookup's 404, a validation's 400, or an empty batch).
  let status = async |request: &WriteRequest, client: &Client| {
    request
      .clone()
      .resolve(&write_args(client.clone()))
      .await
      .err()
      .map(|e| e.status)
  };

  let (mut capability_gated, mut root_gated) = (0, 0);
  for method in WriteRequestMethod::iter() {
    match gate(method) {
      Gate::Gated(request) => {
        capability_gated += 1;
        refuse(&request, "user", &user).await;
        refuse(&request, "device", &device).await;
        let (request, create) = holder_request(request);
        let status = status(&request, &manager).await;
        if create {
          assert_eq!(
            status,
            Some(StatusCode::BAD_REQUEST),
            "{method} must let a manager through its gate, to the \
            name rule"
          );
        } else {
          assert_ne!(
            status,
            Some(StatusCode::FORBIDDEN),
            "{method} must let a manager through its gate"
          );
        }
      }
      Gate::Admin(request) => {
        root_gated += 1;
        refuse(&request, "user", &user).await;
        refuse(&request, "device", &device).await;
        refuse(&request, "manager", &manager).await;
        assert_ne!(
          status(&request, &admin).await,
          Some(StatusCode::FORBIDDEN),
          "{method} must let an admin through its gate"
        );
      }
      Gate::Other => {}
    }
  }
  // The walk covered the whole gated surface (update the counts
  // along with [gate]).
  assert_eq!(capability_gated, 68);
  assert_eq!(root_gated, 2);

  // The node writes by id are scoped by path ([Gate::Other]), but
  // a client holding their capability nowhere is refused before
  // the lookup all the same: an unknown id is a 403, never a 404
  // telling ids apart (nor a read of the file's ciphertext).
  let nobody =
    user_client("admin-gate-nobody", false, Vec::new()).await;
  let unknown = || NodeId::from_u128(0xdead_beef);
  for request in [
    WriteRequest::RotateNodeEnvelopeKey(RotateNodeEnvelopeKey {
      id: unknown(),
      interpolated: false,
      environments: Vec::new(),
    }),
    WriteRequest::UpdateNodeData(UpdateNodeData {
      id: unknown(),
      ..Default::default()
    }),
    WriteRequest::CopyNode(CopyNode {
      id: unknown(),
      name: String::from("gatecheck-copy"),
      parent: None,
    }),
    WriteRequest::DeleteNode(DeleteNode {
      id: unknown(),
      move_children: None,
      interpolated: false,
      environments: Vec::new(),
    }),
  ] {
    refuse(&request, "client holding no file capability", &nobody)
      .await;
  }

  // Nothing any create body names came into being.
  let found = query::search::search(
    String::from("gatecheck"),
    None,
    None,
    true,
  )
  .await
  .unwrap();
  assert!(found.users.is_empty(), "{:?}", found.users);
  assert!(found.devices.is_empty());
  assert!(found.onboarding_keys.is_empty());
  assert!(found.filesystems.is_empty());
  assert!(found.environments.is_empty());
  assert!(found.policies.is_empty());
  assert!(found.encryption_keys.is_empty());
  assert!(found.providers.is_empty());
  assert!(found.secret_mappings.is_empty());

  query::policy::delete_policy(policy.id).await.unwrap();
}

/// The app key's conditional root gates: choosing it (create
/// or update with `app: true`, a re-run on the holder included),
/// unsetting it on the holder, rotating off it or off a key holding
/// a login provider's client secret, uninitializing it, and
/// archiving it. A manager still sets the default, sends
/// `app: false` to a non-holder (a no-op), and rotates and
/// uninitializes unrelated keys.
pub(super) async fn app_key_gate_suite() {
  let manager = manager_client("app-gate-manager").await;
  let admin = admin_client("app-gate-admin").await;
  let previous_default =
    query::encryption_key::default_encryption_key()
      .await
      .unwrap();
  let k1 = seeded_memory_key("app-gate-k1", 101).await;
  let k2 = seeded_memory_key("app-gate-k2", 102).await;
  let k3 = seeded_memory_key("app-gate-k3", 103).await;
  fn forbidden<T>(result: mogh_error::Result<T>, what: &str) {
    match result {
      Ok(_) => panic!("{what} must refuse a manager"),
      Err(e) => assert_eq!(e.status, StatusCode::FORBIDDEN, "{what}"),
    }
  }
  let is_app = |id: EncryptionKeyId| async move {
    query::encryption_key::get_encryption_key(&id.0)
      .await
      .unwrap()
      .app
  };

  // Creating a key as the app key.
  let create = CreateEncryptionKey {
    kms: false,
    name: String::from("app-gate-created"),
    kind: EncryptionKeyKind::Memory,
    key: None,
    path: None,
    provider: None,
    key_id: None,
    default: false,
    app: true,
    cipher: None,
    parts: Vec::new(),
  };
  forbidden(
    create.clone().resolve(&write_args(manager.clone())).await,
    "CreateEncryptionKey app",
  );
  let exists: bool = sqlx::query_scalar(
    "SELECT EXISTS(SELECT 1 FROM encryption_keys \
    WHERE name = 'app-gate-created')",
  )
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert!(!exists, "nothing created");
  let created =
    create.resolve(&write_args(admin.clone())).await.unwrap();
  assert!(created.app);

  // Choosing it, also as a re-run on the holder, and unsetting it.
  forbidden(
    set_app_key(&k1.id, true)
      .resolve(&write_args(manager.clone()))
      .await,
    "UpdateEncryptionKey app: true",
  );
  assert!(!is_app(k1.id.clone()).await);
  let chosen = set_app_key(&k1.id, true)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert!(chosen.app);
  assert!(!is_app(created.id.clone()).await);
  forbidden(
    set_app_key(&k1.id, true)
      .resolve(&write_args(manager.clone()))
      .await,
    "UpdateEncryptionKey app: true on the holder",
  );
  forbidden(
    set_app_key(&k1.id, false)
      .resolve(&write_args(manager.clone()))
      .await,
    "UpdateEncryptionKey app: false on the holder",
  );
  assert!(is_app(k1.id.clone()).await);
  // `false` on another key changes nothing: a manager's too.
  let untouched = set_app_key(&k2.id, false)
    .resolve(&write_args(manager.clone()))
    .await
    .unwrap();
  assert!(!untouched.app);
  assert!(is_app(k1.id.clone()).await);
  // The default flag stays a manager's, on the app key too.
  let default = set_default_key(&k1.id, true)
    .resolve(&write_args(manager.clone()))
    .await
    .unwrap();
  assert!(default.default && default.app);

  // Rotating off the app key; nothing moves when refused.
  forbidden(
    RotateEncryptionKey {
      from: k1.id.clone(),
      to: k2.id.clone(),
    }
    .resolve(&write_args(manager.clone()))
    .await,
    "RotateEncryptionKey from the app key",
  );
  assert!(is_app(k1.id.clone()).await);
  // Rotating off a key holding a login provider's client secret.
  let provider = crate::auth::login_provider::create_provider(
    mogh_auth_client::config::ExternalLoginProvider {
      id: String::from("appGateProvider1"),
      name: String::from("App gate provider"),
      slug: String::from("app-gate-provider"),
      registration_disabled: false,
      token_exchange: Default::default(),
      config:
        mogh_auth_client::config::ExternalLoginProviderConfig::Github(
          mogh_auth_client::config::NamedOauthConfig {
            enabled: true,
            client_id: String::from("client-id"),
            client_secret: String::from("client-secret"),
          },
        ),
    },
  )
  .await
  .unwrap();
  assert_eq!(
    provider.encryption_key.as_ref().map(|key| key.0.as_str()),
    Some(k1.id.0.as_str())
  );
  crate::encryption::rotate_key_contents(
    &k1.id,
    &k3.id,
    Vec::new(),
    true,
  )
  .await
  .unwrap();
  forbidden(
    RotateEncryptionKey {
      from: k3.id.clone(),
      to: k2.id.clone(),
    }
    .resolve(&write_args(manager.clone()))
    .await,
    "RotateEncryptionKey from a key holding a client secret",
  );
  // An unrelated key rotates as before.
  RotateEncryptionKey {
    from: k2.id.clone(),
    to: k3.id.clone(),
  }
  .resolve(&write_args(manager.clone()))
  .await
  .unwrap();
  crate::auth::login_provider::delete_provider(String::from(
    "appGateProvider1",
  ))
  .await
  .unwrap();

  // Uninitializing the app key (its app secrets go with it, for
  // everyone): an admin's; other keys stay a manager's, and an id
  // naming no key is a 404 (a malformed one a 400), not
  // `removed: false`.
  use cicada_client::api::write::UninitializeEncryptionKey;
  forbidden(
    UninitializeEncryptionKey { id: k1.id.clone() }
      .resolve(&write_args(manager.clone()))
      .await,
    "UninitializeEncryptionKey of the app key",
  );
  assert!(crate::encryption::encryption_keys().contains(&k1.id.0));
  let other = UninitializeEncryptionKey { id: k2.id.clone() }
    .resolve(&write_args(manager.clone()))
    .await
    .unwrap();
  assert!(other.removed);
  for (id, status) in [
    (EncryptionKeyId::from_u128(u128::MAX), StatusCode::NOT_FOUND),
    (
      EncryptionKeyId(String::from("not-a-key")),
      StatusCode::BAD_REQUEST,
    ),
  ] {
    let e = UninitializeEncryptionKey { id }
      .resolve(&write_args(manager.clone()))
      .await
      .unwrap_err();
    assert_eq!(e.status, status);
  }
  let app = UninitializeEncryptionKey { id: k1.id.clone() }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert!(app.removed);
  assert!(!crate::encryption::encryption_keys().contains(&k1.id.0));

  // Archiving the app key; archiving clears the flag.
  forbidden(
    DeleteEncryptionKey { id: k1.id.clone() }
      .resolve(&write_args(manager.clone()))
      .await,
    "DeleteEncryptionKey of the app key",
  );
  forbidden(
    BatchDeleteEncryptionKeys {
      ids: vec![k2.id.clone(), k1.id.clone()],
    }
    .resolve(&write_args(manager.clone()))
    .await,
    "BatchDeleteEncryptionKeys with the app key",
  );
  assert!(
    query::encryption_key::get_encryption_key(&k2.id.0)
      .await
      .unwrap()
      .archived
      .is_none()
  );
  // Default back where it was before archiving k1 (the default
  // can't be left on an archived key either way).
  query::encryption_key::update_encryption_key(set_default_key(
    &previous_default.id,
    true,
  ))
  .await
  .unwrap();
  let archived = DeleteEncryptionKey { id: k1.id.clone() }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert!(archived.archived.is_some() && !archived.app);
  // Unrelated keys archive as before.
  DeleteEncryptionKey { id: k2.id.clone() }
    .resolve(&write_args(manager.clone()))
    .await
    .unwrap();

  // k1 and k2 are archived already: one delete purges them.
  for key in [&k1, &k2] {
    query::encryption_key::delete_encryption_key(key.id.0.clone())
      .await
      .unwrap();
  }
  for key in [&k3, &created] {
    purge_key(&key.id).await;
  }
  // No key holds the app flag after the suite.
  let held: bool = sqlx::query_scalar(
    "SELECT EXISTS(SELECT 1 FROM encryption_keys WHERE is_app)",
  )
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert!(!held);
}

/// The kms flag (the WrapKey / UnwrapKey service) takes
/// `encryption_key:custody` on the key both ways, and creating a
/// flagged key custody on every key; a holder without custody has
/// its `false` on an unflagged key dropped, not refused. Unlike
/// default / app it is not a single-holder flag, and it survives
/// the archive.
pub(super) async fn kms_flag_gate_suite() {
  // The custodian holds the manager role: custody on every key.
  let custodian = manager_client("kms-gate-custodian").await;
  let holder = custody_free_client("kms-gate-holder").await;
  let k1 = seeded_memory_key("kms-gate-k1", 111).await;
  let k2 = seeded_memory_key("kms-gate-k2", 112).await;
  fn forbidden<T>(result: mogh_error::Result<T>, what: &str) {
    match result {
      Ok(_) => panic!("{what} must refuse a holder without custody"),
      Err(e) => assert_eq!(e.status, StatusCode::FORBIDDEN, "{what}"),
    }
  }
  let is_kms = |id: EncryptionKeyId| async move {
    query::encryption_key::get_encryption_key(&id.0)
      .await
      .unwrap()
      .kms
  };

  // Creating a key with the flag.
  let create = CreateEncryptionKey {
    name: String::from("kms-gate-created"),
    kind: EncryptionKeyKind::Memory,
    key: None,
    path: None,
    provider: None,
    key_id: None,
    default: false,
    app: false,
    kms: true,
    cipher: None,
    parts: Vec::new(),
  };
  forbidden(
    create.clone().resolve(&write_args(holder.clone())).await,
    "CreateEncryptionKey kms",
  );
  let created = create
    .resolve(&write_args(custodian.clone()))
    .await
    .unwrap();
  assert!(created.kms);

  // Flagging and unflagging.
  forbidden(
    set_kms_key(&k1.id, true)
      .resolve(&write_args(holder.clone()))
      .await,
    "UpdateEncryptionKey kms: true",
  );
  assert!(!is_kms(k1.id.clone()).await);
  let flagged = set_kms_key(&k1.id, true)
    .resolve(&write_args(custodian.clone()))
    .await
    .unwrap();
  assert!(flagged.kms);
  // Not single-holder: the created key keeps the flag.
  assert!(is_kms(created.id.clone()).await);
  forbidden(
    set_kms_key(&k1.id, false)
      .resolve(&write_args(holder.clone()))
      .await,
    "UpdateEncryptionKey kms: false on a flagged key",
  );
  assert!(is_kms(k1.id.clone()).await);
  // `false` on an unflagged key changes nothing: without custody too.
  let untouched = set_kms_key(&k2.id, false)
    .resolve(&write_args(holder.clone()))
    .await
    .unwrap();
  assert!(!untouched.kms);
  assert!(is_kms(k1.id.clone()).await);

  // Unloading, archiving and purging a flagged key cut off the
  // Cores wrapped under it (for good, once purged), like unsetting
  // the flag: custody of the key. A refused batch leaves every key
  // in it untouched.
  forbidden(
    UninitializeEncryptionKey { id: k1.id.clone() }
      .resolve(&write_args(holder.clone()))
      .await,
    "UninitializeEncryptionKey of a kms key",
  );
  assert!(crate::encryption::encryption_keys().contains(&k1.id.0));
  forbidden(
    DeleteEncryptionKey { id: k1.id.clone() }
      .resolve(&write_args(holder.clone()))
      .await,
    "DeleteEncryptionKey archiving a kms key",
  );
  forbidden(
    BatchDeleteEncryptionKeys {
      ids: vec![k2.id.clone(), k1.id.clone()],
    }
    .resolve(&write_args(holder.clone()))
    .await,
    "BatchDeleteEncryptionKeys with a kms key",
  );
  let archived = |id: EncryptionKeyId| async move {
    query::encryption_key::get_encryption_key(&id.0)
      .await
      .unwrap()
      .archived
      .is_some()
  };
  assert!(!archived(k1.id.clone()).await);
  assert!(!archived(k2.id.clone()).await);
  // The flag survives the archive (unlike default / app) and the
  // restore.
  let archived_key = DeleteEncryptionKey { id: k1.id.clone() }
    .resolve(&write_args(custodian.clone()))
    .await
    .unwrap();
  assert!(archived_key.archived.is_some() && archived_key.kms);
  forbidden(
    DeleteEncryptionKey { id: k1.id.clone() }
      .resolve(&write_args(holder.clone()))
      .await,
    "DeleteEncryptionKey purging an archived kms key",
  );
  forbidden(
    BatchDeleteEncryptionKeys {
      ids: vec![k1.id.clone()],
    }
    .resolve(&write_args(holder.clone()))
    .await,
    "BatchDeleteEncryptionKeys purging an archived kms key",
  );
  assert!(archived(k1.id.clone()).await);
  let restored = RestoreEncryptionKey { id: k1.id.clone() }
    .resolve(&write_args(holder.clone()))
    .await
    .unwrap();
  assert!(restored.archived.is_none() && restored.kms);
  crate::encryption::encryption_keys()
    .insert(
      &k1.id.0,
      mogh_encryption::Key::from_bytes(&mut [111; 32]),
      Default::default(),
    )
    .unwrap();
  let unloaded = UninitializeEncryptionKey { id: k1.id.clone() }
    .resolve(&write_args(custodian.clone()))
    .await
    .unwrap();
  assert!(unloaded.removed);
  // The custodian takes the flag off; then the holder archives
  // and purges the key again.
  let unset = set_kms_key(&k1.id, false)
    .resolve(&write_args(custodian.clone()))
    .await
    .unwrap();
  assert!(!unset.kms);
  for _ in 0..2 {
    DeleteEncryptionKey { id: k1.id.clone() }
      .resolve(&write_args(holder.clone()))
      .await
      .unwrap();
  }
  assert!(
    query::encryption_key::find_encryption_key(&k1.id.0)
      .await
      .is_err()
  );
  // The custodian purges a flagged key.
  for _ in 0..2 {
    DeleteEncryptionKey {
      id: created.id.clone(),
    }
    .resolve(&write_args(custodian.clone()))
    .await
    .unwrap();
  }

  purge_key(&k2.id).await;
}

/// UpdateFilesystem's gates: the settings take `filesystem:update`,
/// a source change (provider / repo / git_ref / subpath /
/// clear_source) `filesystem:source` and a key change
/// `encryption_key:attach`, which the policies grant none of,
/// however many file capabilities they grant.
/// Combining clear_source with source fields is refused (400)
/// before the gate.
pub(super) async fn filesystem_update_gate_suite() {
  use cicada_client::api::write::CreateNode;
  use cicada_client::entities::node::NodeKind;

  let admin = user_client("fs-gate-admin", true, Vec::new()).await;
  let member = user_client(
    "fs-gate-member",
    false,
    vec![String::from("fs-gate-group")],
  )
  .await;
  let k1 = seeded_memory_key("fs-gate-k1", 95).await;
  let k2 = seeded_memory_key("fs-gate-k2", 96).await;
  let fs = CreateFilesystem {
    encryption_key: Some(k1.id.clone()),
    ..filesystem_body("fs-gate")
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  let file = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("fs-gate.txt"),
    kind: NodeKind::File,
    data: Some(String::from("fs-gate-contents")),
    ..Default::default()
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("fs-gate-policy"),
    enabled: true,
    groups: Some(vec![String::from("fs-gate-group")]),
    roles: None,
    capabilities: Some(vec![Capability::FileRead]),
    environments: None,
    filesystems: scope(Some(vec![fs.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let grant_files = || {
    query::policy::update_policy(UpdatePolicy {
      id: policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      roles: Some(vec![String::from("writer")]),
      capabilities: Some(vec![Capability::FilePurge]),
      environments: None,
      filesystems: None,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
  };
  let update_fs = || UpdateFilesystem {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    source_environments: None,
    id: fs.id.clone(),
    name: None,
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
    clear_source: None,
  };
  let as_member = async |request: UpdateFilesystem| {
    request.resolve(&write_args(member.clone())).await
  };

  // Read-only on the filesystem: even the settings are refused.
  let err = as_member(UpdateFilesystem {
    checkpointing: Some(CheckpointingMode::Disabled),
    ..update_fs()
  })
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // Every file capability: the filesystem's own settings stay
  // refused, the current name re-sent along with them (no rename)
  // included, and so does a rename.
  grant_files().await.unwrap();
  for request in [
    UpdateFilesystem {
      checkpointing: Some(CheckpointingMode::Disabled),
      name: Some(String::from("fs-gate")),
      ..update_fs()
    },
    UpdateFilesystem {
      name: Some(String::from("fs-gate-renamed")),
      ..update_fs()
    },
  ] {
    let err = as_member(request).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN);
  }
  assert_eq!(
    query::filesystem::fetch_any(&fs.id).await.unwrap().name,
    "fs-gate"
  );
  // An admin renames (and back, so the fixture keeps its name).
  let renamed = UpdateFilesystem {
    name: Some(String::from("fs-gate-renamed")),
    ..update_fs()
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(renamed.name, "fs-gate-renamed");
  UpdateFilesystem {
    name: Some(String::from("fs-gate")),
    ..update_fs()
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();

  // A key change, and every source field (each on its own), are
  // FORBIDDEN too, before any lookup (neither the provider nor the
  // key needs to exist).
  let provider = || Some(ProviderId::from_u128(1));
  for (label, request) in [
    (
      "encryption_key",
      UpdateFilesystem {
        encryption_key: Some(k2.id.clone()),
        ..update_fs()
      },
    ),
    (
      "unknown encryption_key",
      UpdateFilesystem {
        encryption_key: Some(EncryptionKeyId::from_u128(1)),
        ..update_fs()
      },
    ),
    (
      "provider + repo",
      UpdateFilesystem {
        provider: provider(),
        repo: Some(String::from("attacker/repo")),
        ..update_fs()
      },
    ),
    (
      "provider",
      UpdateFilesystem {
        provider: provider(),
        ..update_fs()
      },
    ),
    (
      "repo",
      UpdateFilesystem {
        repo: Some(String::from("x/y")),
        ..update_fs()
      },
    ),
    (
      "git_ref",
      UpdateFilesystem {
        git_ref: Some(String::from("main")),
        ..update_fs()
      },
    ),
    (
      "subpath",
      UpdateFilesystem {
        subpath: Some(String::from("config")),
        ..update_fs()
      },
    ),
    (
      "clear_source",
      UpdateFilesystem {
        clear_source: Some(true),
        ..update_fs()
      },
    ),
    // The gate runs before the settings apply: nothing of an
    // otherwise allowed rename lands with it.
    (
      "rename + encryption_key",
      UpdateFilesystem {
        name: Some(String::from("fs-gate-sneaky")),
        encryption_key: Some(k2.id.clone()),
        ..update_fs()
      },
    ),
  ] {
    let err = as_member(request).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "{label}");
  }
  // `clear_source: false` asks for nothing: settings only, which
  // an admin changes.
  let updated = UpdateFilesystem {
    clear_source: Some(false),
    checkpointing: Some(CheckpointingMode::Disabled),
    ..update_fs()
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(updated.checkpointing, CheckpointingMode::Disabled);

  // clear_source with a source field is contradictory: 400, for
  // the member and the admin alike (checked before the gate).
  for client in [&member, &admin] {
    let err = UpdateFilesystem {
      clear_source: Some(true),
      repo: Some(String::from("x/y")),
      ..update_fs()
    }
    .resolve(&write_args(client.clone()))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
  }

  // `filesystem:source` and `filesystem:rename` stand alone: a
  // member holding them (and the reader role, the naming rule's)
  // clears a source (none here, so nothing changes) and renames,
  // while the settings stay refused, sent alone or along.
  let sourcer = user_client(
    "fs-gate-sourcer",
    false,
    vec![String::from("fs-gate-sourcers")],
  )
  .await;
  let sourcer_policy = query::policy::create_policy(CreatePolicy {
    name: String::from("fs-gate-sourcer-policy"),
    enabled: true,
    groups: Some(vec![String::from("fs-gate-sourcers")]),
    roles: Some(vec![String::from("reader")]),
    capabilities: Some(vec![
      Capability::FilesystemSource,
      Capability::FilesystemRename,
    ]),
    environments: None,
    filesystems: scope(Some(vec![fs.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let as_sourcer = async |request: UpdateFilesystem| {
    request.resolve(&write_args(sourcer.clone())).await
  };
  as_sourcer(UpdateFilesystem {
    clear_source: Some(true),
    ..update_fs()
  })
  .await
  .unwrap();
  let renamed = as_sourcer(UpdateFilesystem {
    name: Some(String::from("fs-gate-sourced")),
    ..update_fs()
  })
  .await
  .unwrap();
  assert_eq!(renamed.name, "fs-gate-sourced");
  as_sourcer(UpdateFilesystem {
    name: Some(String::from("fs-gate")),
    ..update_fs()
  })
  .await
  .unwrap();
  for request in [
    UpdateFilesystem {
      interpolation: Some(
        cicada_client::entities::InterpolationMode::Disabled,
      ),
      ..update_fs()
    },
    UpdateFilesystem {
      clear_source: Some(true),
      checkpointing: Some(CheckpointingMode::Enabled),
      ..update_fs()
    },
    UpdateFilesystem {
      name: Some(String::from("fs-gate")),
      checkpointing: Some(CheckpointingMode::Enabled),
      ..update_fs()
    },
  ] {
    let err = as_sourcer(request).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  }
  query::policy::delete_policy(sourcer_policy.id)
    .await
    .unwrap();

  // The refusals changed nothing: no source, the key and the name
  // as they were, the file still under k1.
  let current = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert_eq!(current.name, "fs-gate");
  assert_eq!(current.encryption_key.as_ref().unwrap().0, k1.id.0);
  assert!(
    query::filesystem_source::get_source(&fs.id)
      .await
      .unwrap()
      .is_none()
  );
  let node_key = async || {
    query::node::get_node(&file.id.0)
      .await
      .unwrap()
      .encryption_key
      .unwrap()
      .0
  };
  assert_eq!(node_key().await, k1.id.0);

  // The admin passes the same gate: the key change re-keys the
  // filesystem and its nodes.
  let rekeyed = UpdateFilesystem {
    encryption_key: Some(k2.id.clone()),
    ..update_fs()
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(rekeyed.encryption_key.as_ref().unwrap().0, k2.id.0);
  assert_eq!(rekeyed.unrotated_nodes, 0);
  assert_eq!(node_key().await, k2.id.0);
  let entity = crate::encryption::decrypt_node(
    query::node::get_node(&file.id.0).await.unwrap(),
    &crate::encryption::Interpolation::Disabled,
  )
  .await
  .unwrap();
  assert_eq!(entity.data.as_deref(), Some("fs-gate-contents"));

  query::policy::delete_policy(policy.id.clone())
    .await
    .unwrap();
  purge_fs(&fs.id).await;
  purge_key(&k1.id).await;
  purge_key(&k2.id).await;
}

/// What guards the login providers' client secrets beyond the app
/// flag itself: every change deciding whether they can be read, or
/// where they rest, is an admin's (403 for a manager),
/// like managing the providers.
///
/// - The keys: unloading, rotating off, or moving to another key
///   provider the app key, a key a client secret still rests under,
///   and every key on either's load chain (a bootstrap key of a
///   provider they load through).
/// - The key providers on those chains: connection / credential
///   updates, credential moves and rewraps (a rename stays a
///   manager's, and so does everything off the chains).
/// - Client secrets rest only under a chosen app key, never a
///   fallback a manager's default flag picks (409).
/// - The key-wide rotation checks again at the write: a
///   manager's never moves a client secret, nor a TOTP secret off
///   the app key, even when the key turned into one after the
///   resolver's check.
/// - An admin's api keys (the `/auth/manage` credential) are
///   an admin's to manage: a manager may not even disable or
///   delete one.
pub(super) async fn login_secret_gate_suite() {
  use cicada_client::{
    api::write::UninitializeEncryptionKey,
    entities::{
      encryption_key::EncryptionKeyRecord, provider::ProviderRecord,
    },
  };
  use mogh_auth_server::AuthImpl as _;

  use crate::{
    auth::{CicadaAuthImpl, login_provider as lp},
    db::{
      query::{encryption_key as ek, provider as kp},
      sql::{id_uuid, new_id},
    },
    encryption::encryption_keys,
  };

  let manager = manager_client("lsg-manager").await;
  let admin = admin_client("lsg-admin").await;
  fn forbidden<T>(result: mogh_error::Result<T>, what: &str) {
    match result {
      Ok(_) => panic!("{what} must refuse a manager"),
      Err(e) => assert_eq!(e.status, StatusCode::FORBIDDEN, "{what}"),
    }
  }
  async fn provider(
    name: &str,
    bootstrap: &EncryptionKeyRecord,
  ) -> ProviderRecord {
    kp::create_provider(kp::CreateProviderQuery {
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from(name),
      kind: ProviderKind::Vault,
      endpoint: String::from("http://127.0.0.1:8200"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: None,
      certificate_path: None,
      certificate_key_path: None,
      encryption_key: Some(id_uuid(&bootstrap.id).unwrap()),
      credential: Some(encrypted_data(name)),
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    })
    .await
    .unwrap()
  }
  let update_provider = |id: &ProviderId| UpdateProvider {
    clear_credential: None,
    cache_ttl_secs: None,
    poll_interval_secs: None,
    id: id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: None,
    credential_id: None,
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  };
  let endpoint_of = |id: ProviderId| async move {
    kp::get_provider(&id.0).await.unwrap().endpoint
  };
  let github = |id: &str, secret: &str| {
    mogh_auth_client::config::ExternalLoginProvider {
      id: String::from(id),
      name: format!("LSG {id}"),
      slug: format!("lsg-{}", id.to_lowercase()),
      registration_disabled: false,
      token_exchange: Default::default(),
      config:
        mogh_auth_client::config::ExternalLoginProviderConfig::Github(
          mogh_auth_client::config::NamedOauthConfig {
            enabled: true,
            client_id: String::from("client-id"),
            client_secret: String::from(secret),
          },
        ),
    }
  };
  let provider_key = |id: &str| {
    let id = String::from(id);
    async move {
      crate::db::query::login_provider::find_stored_login_provider(
        &id,
      )
      .await
      .unwrap()
      .unwrap()
      .record
      .encryption_key
      .map(|key| key.0)
    }
  };

  // The app key is an External key on `chain`, whose credential
  // `root` bootstraps: root -> chain -> app. `spare` is a provider
  // no guarding key loads through.
  let root = seeded_memory_key("lsg-root", 131).await;
  let chain = provider("lsg-chain", &root).await;
  let spare = provider("lsg-spare", &root).await;
  let app = ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
    kind: EncryptionKeyKind::External,
    path: None,
    key: Some(String::from("secret/cicada/lsg-app")),
    provider: Some(id_uuid(&chain.id).unwrap()),
    ..disk_key_query("lsg-app")
  })
  .await
  .unwrap();
  encryption_keys()
    .insert(
      &app.id.0,
      mogh_encryption::Key::from_bytes(&mut [132; 32]),
      Default::default(),
    )
    .unwrap();
  let other = seeded_memory_key("lsg-other", 133).await;
  let to = seeded_memory_key("lsg-to", 134).await;

  // ==== client secrets only under a chosen app key ====

  // A manager's default flag picks the fallback for TOTP, never
  // for a client secret: 409, nothing stored.
  let previous_default = ek::default_encryption_key().await.unwrap();
  set_default_key(&other.id, true)
    .resolve(&write_args(manager.clone()))
    .await
    .unwrap();
  let err = lp::create_provider(github("lsgProvider00001", "s1"))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  assert!(
    format!("{:#}", err.error).contains("choose an app key first"),
    "{:#}",
    err.error
  );
  assert!(
    crate::db::query::login_provider::find_stored_login_provider(
      "lsgProvider00001"
    )
    .await
    .unwrap()
    .is_none()
  );
  set_app_key(&app.id, true)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  lp::create_provider(github("lsgProvider00001", "s1"))
    .await
    .unwrap();
  assert_eq!(
    provider_key("lsgProvider00001").await,
    Some(app.id.0.clone())
  );

  // ==== the app key and its load chain ====

  for (id, what) in [
    (&app.id, "UninitializeEncryptionKey of the app key"),
    (&root.id, "UninitializeEncryptionKey on the app key's chain"),
  ] {
    forbidden(
      UninitializeEncryptionKey { id: id.clone() }
        .resolve(&write_args(manager.clone()))
        .await,
      what,
    );
    assert!(encryption_keys().contains(&id.0), "{what}");
  }
  forbidden(
    RotateEncryptionKey {
      from: root.id.clone(),
      to: to.id.clone(),
    }
    .resolve(&write_args(manager.clone()))
    .await,
    "RotateEncryptionKey off the app key's bootstrap key",
  );
  assert_eq!(
    kp::get_provider(&chain.id.0)
      .await
      .unwrap()
      .encryption_key
      .map(|key| key.0),
    Some(root.id.0.clone())
  );
  forbidden(
    UpdateEncryptionKey {
      provider: Some(spare.id.clone()),
      ..set_default_key(&app.id, false)
    }
    .resolve(&write_args(manager.clone()))
    .await,
    "UpdateEncryptionKey provider of the app key",
  );
  // Re-sending its current provider moves nothing: a manager's too.
  UpdateEncryptionKey {
    provider: Some(chain.id.clone()),
    default: None,
    ..set_default_key(&app.id, false)
  }
  .resolve(&write_args(manager.clone()))
  .await
  .unwrap();
  // The provider it loads through.
  forbidden(
    UpdateProvider {
      endpoint: Some(String::from("http://attacker.example.com")),
      // Re-entered, so the endpoint rule passes: G5 refuses.
      credential: Some(String::from("lsg-attacker-token")),
      ..update_provider(&chain.id)
    }
    .resolve(&write_args(manager.clone()))
    .await,
    "UpdateProvider endpoint on the app key's chain",
  );
  assert_eq!(
    endpoint_of(chain.id.clone()).await,
    "http://127.0.0.1:8200"
  );
  forbidden(
    UpdateProvider {
      credential_id: Some(String::from("role")),
      ..update_provider(&chain.id)
    }
    .resolve(&write_args(manager.clone()))
    .await,
    "UpdateProvider credential id on the app key's chain",
  );
  forbidden(
    UpdateProviderEncryptionKey {
      id: chain.id.clone(),
      encryption_key: other.id.clone(),
    }
    .resolve(&write_args(manager.clone()))
    .await,
    "UpdateProviderEncryptionKey on the app key's chain",
  );
  forbidden(
    RotateProviderEnvelopeKey {
      id: chain.id.clone(),
    }
    .resolve(&write_args(manager.clone()))
    .await,
    "RotateProviderEnvelopeKey on the app key's chain",
  );
  assert_eq!(
    kp::get_provider_credential(&chain.id)
      .await
      .unwrap()
      .map(|credential| credential.key),
    Some(String::from("lsg-chain-key"))
  );
  // A rename stays a manager's, and so does a provider off the
  // chains; an admin passes.
  let renamed = UpdateProvider {
    name: Some(String::from("lsg-chain-renamed")),
    ..update_provider(&chain.id)
  }
  .resolve(&write_args(manager.clone()))
  .await
  .unwrap();
  assert_eq!(renamed.name, "lsg-chain-renamed");
  // Only a change counts: re-sending the stored connection (as
  // Terraform sends `endpoint` on every update), normalized, or
  // clearing what is not stored, is still a rename.
  let renamed = UpdateProvider {
    name: Some(String::from("lsg-chain-renamed-2")),
    endpoint: Some(String::from(" http://127.0.0.1:8200 ")),
    credential_id: Some(String::new()),
    token_path: Some(String::new()),
    ..update_provider(&chain.id)
  }
  .resolve(&write_args(manager.clone()))
  .await
  .unwrap();
  assert_eq!(renamed.name, "lsg-chain-renamed-2");
  assert_eq!(renamed.endpoint, "http://127.0.0.1:8200");
  assert!(renamed.credential_set);
  // Checked again on the locked row: an endpoint moved while the
  // rename waits would be moved back by the re-sent old value
  // (409, nothing written).
  {
    let chain_uuid = id_uuid(&chain.id).unwrap();
    let mut holder = crate::db::pool().begin().await.unwrap();
    sqlx::query("UPDATE providers SET endpoint = $2 WHERE id = $1")
      .bind(chain_uuid)
      .bind("http://127.0.0.9:8200")
      .execute(&mut *holder)
      .await
      .unwrap();
    let task = {
      let args = write_args(manager.clone());
      let update = UpdateProvider {
        name: Some(String::from("lsg-chain-renamed-3")),
        endpoint: Some(String::from("http://127.0.0.1:8200")),
        ..update_provider(&chain.id)
      };
      tokio::spawn(async move { update.resolve(&args).await })
    };
    assert_blocked(
      &task,
      &[backend_pid(&mut holder).await],
      "the unchanged-endpoint rename",
    )
    .await;
    holder.commit().await.unwrap();
    let err = task.await.unwrap().unwrap_err();
    assert_eq!(err.status, StatusCode::CONFLICT, "{:#}", err.error);
    let stored = kp::get_provider(&chain.id.0).await.unwrap();
    assert_eq!(stored.endpoint, "http://127.0.0.9:8200");
    assert_eq!(stored.name, "lsg-chain-renamed-2");
    sqlx::query("UPDATE providers SET endpoint = $2 WHERE id = $1")
      .bind(chain_uuid)
      .bind("http://127.0.0.1:8200")
      .execute(crate::db::pool())
      .await
      .unwrap();
  }
  UpdateProvider {
    endpoint: Some(String::from("http://127.0.0.2:8200")),
    // The endpoint re-entry rule: the credential comes along.
    credential: Some(String::from("lsg-spare-token")),
    ..update_provider(&spare.id)
  }
  .resolve(&write_args(manager.clone()))
  .await
  .unwrap();
  UpdateProvider {
    endpoint: Some(String::from("http://127.0.0.3:8200")),
    // The endpoint re-entry rule: the credential comes along.
    credential: Some(String::from("lsg-chain-token")),
    ..update_provider(&chain.id)
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(
    endpoint_of(chain.id.clone()).await,
    "http://127.0.0.3:8200"
  );
  // Unrelated keys stay a manager's.
  assert!(
    UninitializeEncryptionKey { id: to.id.clone() }
      .resolve(&write_args(manager.clone()))
      .await
      .unwrap()
      .removed
  );
  encryption_keys()
    .insert(
      &to.id.0,
      mogh_encryption::Key::from_bytes(&mut [134; 32]),
      Default::default(),
    )
    .unwrap();

  // ==== a key still holding a client secret ====

  // Unsetting the flag moves nothing: the secret stays on `app`,
  // which (and its chain) still guards it.
  set_app_key(&app.id, false)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert_eq!(
    ek::login_secret_guard(&app.id).await.unwrap(),
    Some(ek::LoginSecretGuard::HoldsSecrets)
  );
  assert_eq!(
    ek::login_secret_guard(&root.id).await.unwrap(),
    Some(ek::LoginSecretGuard::LoadChain(String::from("lsg-app")))
  );
  assert_eq!(ek::login_secret_guard(&to.id).await.unwrap(), None);
  forbidden(
    UninitializeEncryptionKey { id: app.id.clone() }
      .resolve(&write_args(manager.clone()))
      .await,
    "UninitializeEncryptionKey of a key holding a client secret",
  );
  assert!(encryption_keys().contains(&app.id.0));
  forbidden(
    RotateEncryptionKey {
      from: app.id.clone(),
      to: to.id.clone(),
    }
    .resolve(&write_args(manager.clone()))
    .await,
    "RotateEncryptionKey off a key holding a client secret",
  );
  forbidden(
    UpdateProvider {
      endpoint: Some(String::from("http://attacker.example.com")),
      // Re-entered, so the endpoint rule passes: G5 refuses.
      credential: Some(String::from("lsg-attacker-token")),
      ..update_provider(&chain.id)
    }
    .resolve(&write_args(manager.clone()))
    .await,
    "UpdateProvider endpoint on a holder's chain",
  );
  // No app key chosen: a changed client secret is refused (409)
  // rather than sealed under the fallback, and the old one stays.
  let err = lp::update_provider(github("lsgProvider00001", "s2"))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  assert_eq!(
    lp::get_provider(String::from("lsgProvider00001"))
      .await
      .unwrap()
      .unwrap()
      .config
      .client_secret(),
    "s1"
  );

  // ==== the key-wide rotation checks again at the write ====

  // A manager's rotation that passed its check before the key
  // took a client secret (here: the resolver's check skipped, as
  // if read before) leaves the secret in place: 403.
  let err = crate::encryption::rotate_key_contents(
    &app.id,
    &to.id,
    Vec::new(),
    false,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  assert_eq!(
    provider_key("lsgProvider00001").await,
    Some(app.id.0.clone())
  );
  // A user's TOTP secret under what became the app key stays too;
  // under a key that is not the app key, a manager's rotation
  // moves it as before.
  let totp_user =
    user_client("lsg-totp-user", false, Vec::new()).await;
  let totp_user_uid = totp_user.as_user().unwrap().id.clone();
  let totp_user_id = totp_user_uid.0.clone();
  let totp_key = || {
    let id = totp_user_id.clone();
    async move {
      crate::db::query::user::get_user(&id)
        .await
        .unwrap()
        .totp_encryption_key
        .map(|key| key.0)
    }
  };
  set_app_key(&other.id, true)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  // Choosing `other` moved the client secret onto it as well.
  assert_eq!(
    provider_key("lsgProvider00001").await,
    Some(other.id.0.clone())
  );
  CicadaAuthImpl
    .update_user_stored_totp(
      totp_user_id.clone(),
      String::from("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
      Vec::new(),
    )
    .await
    .unwrap();
  assert_eq!(totp_key().await, Some(other.id.0.clone()));
  let err = crate::encryption::rotate_key_contents(
    &other.id,
    &to.id,
    Vec::new(),
    false,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  let message = format!("{:#}", err.error);
  assert!(
    message.contains("1 login provider client secret(s)")
      && message.contains("1 user TOTP secret(s)"),
    "{message}"
  );
  assert_eq!(totp_key().await, Some(other.id.0.clone()));
  assert_eq!(
    provider_key("lsgProvider00001").await,
    Some(other.id.0.clone())
  );
  // An admin's moves both.
  let moved = crate::encryption::rotate_key_contents(
    &other.id,
    &to.id,
    Vec::new(),
    true,
  )
  .await
  .unwrap();
  assert_eq!((moved.login_providers, moved.users), (1, 1));
  assert_eq!(totp_key().await, Some(to.id.0.clone()));
  // `to` holds the client secret now; the TOTP leg alone (off a
  // key that is not the app key) stays a manager's.
  lp::delete_provider(String::from("lsgProvider00001"))
    .await
    .unwrap();
  let moved = crate::encryption::rotate_key_contents(
    &to.id,
    &other.id,
    Vec::new(),
    false,
  )
  .await
  .unwrap();
  assert_eq!(moved.users, 1);
  assert_eq!(totp_key().await, Some(other.id.0.clone()));
  CicadaAuthImpl
    .remove_user_stored_totp(totp_user_id.clone())
    .await
    .unwrap();

  // ==== an admin's api keys ====

  let admin_id = admin.as_user().unwrap().id.clone();
  let key = query::api_key::create_api_key(
    query::api_key::CreateApiKeyQuery {
      user: admin_id,
      name: String::from("lsg-admin-key"),
      key: String::from("K_lsg_admin_K"),
      secret: bcrypt::hash("lsg-secret", 4).unwrap(),
      enabled: false,
      expires_at: None,
      cidr_whitelist: vec![String::from("10.0.0.0/8")],
    },
  )
  .await
  .unwrap();
  let update =
    |enabled: Option<bool>,
     name: Option<&str>,
     cidr_whitelist: Option<Vec<String>>| UpdateApiKey {
      id: key.id.clone(),
      name: name.map(String::from),
      enabled,
      cidr_whitelist,
    };
  for (request, what) in [
    (update(Some(true), None, None), "re-enabling"),
    (update(Some(false), None, None), "disabling"),
    (
      update(None, None, Some(Vec::new())),
      "clearing the whitelist",
    ),
    (update(None, Some("lsg-renamed"), None), "renaming"),
  ] {
    forbidden(
      request.resolve(&write_args(manager.clone())).await,
      &format!("UpdateApiKey {what} an admin's key"),
    );
  }
  let err = update(Some(false), None, None)
    .resolve(&write_args(manager.clone()))
    .await
    .unwrap_err();
  assert!(
    format!("{:#}", err.error)
      .contains("Only an admin can manage another admin's api key"),
    "{:#}",
    err.error
  );
  // A manager's batch delete drops it (batch filter contract).
  let deleted = BatchDeleteApiKeys {
    ids: vec![key.id.clone()],
  }
  .resolve(&write_args(manager.clone()))
  .await
  .unwrap();
  assert!(deleted.is_empty());
  let stored =
    query::api_key::find_api_key(key.key.clone()).await.unwrap();
  assert!(!stored.enabled);
  assert_eq!(stored.name, "lsg-admin-key");
  assert_eq!(stored.cidr_whitelist, ["10.0.0.0/8"]);
  // The admin (its owner) manages it, revoking included.
  let enabled = update(Some(true), None, None)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert!(enabled.enabled);
  let disabled = update(Some(false), None, None)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert!(!disabled.enabled);
  let deleted = BatchDeleteApiKeys {
    ids: vec![key.id.clone()],
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(deleted.len(), 1);

  // ==== cleanup ====

  set_app_key(&other.id, false)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  set_default_key(&previous_default.id, true)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  purge_key(&app.id).await;
  for provider in [&chain, &spare] {
    kp::delete_provider(provider.id.0.clone()).await.unwrap();
    kp::delete_provider(provider.id.0.clone()).await.unwrap();
  }
  for key in [&root, &other, &to] {
    purge_key(&key.id).await;
  }
  query::user::delete_user(totp_user_uid).await.unwrap();
  let held: bool = sqlx::query_scalar(
    "SELECT EXISTS(SELECT 1 FROM encryption_keys WHERE is_app)",
  )
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert!(!held);
}

/// The key exfiltration gates: an External key loads through its
/// key provider, whose endpoint is handed the key's location (a
/// Cicada provider: the wrapped key blob) on every load. So moving
/// an External key onto another provider, and changing the
/// connection or credential of a provider any encryption key lives
/// on (archived ones included), take `encryption_key:custody`
/// (403 for a user holding every other capability); a rename, and
/// moving the provider's stored credential to another bootstrap
/// key, need none. Both are decided again on the locked row, shown
/// with a deterministic interleaving.
pub(super) async fn key_provider_gate_suite() {
  use cicada_client::entities::{
    encryption_key::EncryptionKeyRecord, provider::ProviderRecord,
  };

  use crate::db::{
    query::{encryption_key as ek, provider as kp},
    sql::{id_uuid, new_id},
  };

  let no_custody = custody_free_client("kpg-no-custody").await;
  let admin = admin_client("kpg-admin").await;
  fn forbidden<T>(result: mogh_error::Result<T>, what: &str) {
    match result {
      Ok(_) => panic!("{what} must refuse a user without custody"),
      Err(e) => {
        assert_eq!(e.status, StatusCode::FORBIDDEN, "{what}");
        assert!(
          format!("{:#}", e.error).contains("encryption_key:custody"),
          "{what}: {:#}",
          e.error
        );
      }
    }
  }
  let root = seeded_memory_key("kpg-root", 141).await;
  let root_2 = seeded_memory_key("kpg-root-2", 142).await;
  // A live mock: moving a key between providers loads it through
  // the target, so the locations must actually serve.
  let vault = super::vault_mock::MockVault::start().await;
  // A Vault provider whose inline credential really is sealed
  // under `root` (the stored credential move rewraps it).
  let provider = |name: &'static str| {
    let root = root.id.clone();
    let endpoint = vault.endpoint();
    async move {
      let id = new_id();
      let credential = crate::encryption::encrypt_data(
        &root.0,
        br#"{"token":"kpg-token"}"#,
        &ProviderId::from_u128(id.as_u128()).0,
      )
      .await
      .unwrap();
      kp::create_provider(kp::CreateProviderQuery {
        cache_ttl_secs: 120,
        poll_interval_secs: 300,
        id,
        name: String::from(name),
        kind: ProviderKind::Vault,
        endpoint,
        auth_endpoint: None,
        kms_id: None,
        credential_id: None,
        token_path: None,
        certificate_path: None,
        certificate_key_path: None,
        encryption_key: Some(id_uuid(&root).unwrap()),
        credential: Some(credential),
        namespace: None,
        kv_mount: None,
        auth_mount: None,
        role: None,
        federation_idp: None,
        federation_protocol: None,
        project_id: None,
        jwt_path: None,
      })
      .await
      .unwrap()
    }
  };
  async fn external_key(
    name: &str,
    provider: &ProviderRecord,
    vault: &super::vault_mock::MockVault,
  ) -> EncryptionKeyRecord {
    // Real material in the mock, verifiable against the row: a
    // provider move loads the key through the target before
    // re-pointing it.
    let material = mogh_encryption::Key::generate();
    let location = format!("secret/cicada/{name}");
    vault.put(
      &location,
      serde_json::json!({
        "key": material.to_base64url().as_str()
      }),
    );
    let (verification, encrypted) =
      crate::encryption::new_verification(
        &material,
        Default::default(),
      )
      .unwrap();
    ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
      kind: EncryptionKeyKind::External,
      path: None,
      key: Some(location),
      provider: Some(id_uuid(&provider.id).unwrap()),
      verification,
      verification_encrypted: encrypted.data,
      verification_nonce: encrypted.nonce,
      ..disk_key_query(name)
    })
    .await
    .unwrap()
  }
  let update_provider = |id: &ProviderId| UpdateProvider {
    clear_credential: None,
    cache_ttl_secs: None,
    poll_interval_secs: None,
    id: id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: None,
    credential_id: None,
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  };
  let move_key = |id: &EncryptionKeyId, provider: &ProviderId| {
    UpdateEncryptionKey {
      provider: Some(provider.clone()),
      default: None,
      ..set_default_key(id, false)
    }
  };
  let endpoint_of = |id: ProviderId| async move {
    kp::get_provider(&id.0).await.unwrap().endpoint
  };
  let provider_of = |id: EncryptionKeyId| async move {
    ek::get_encryption_key(&id.0)
      .await
      .unwrap()
      .provider
      .unwrap()
      .0
  };

  // `used` holds an active key, `archived_only` an archived one;
  // nothing lives on `spare` or `unused`.
  let used = provider("kpg-used").await;
  let archived_only = provider("kpg-archived-only").await;
  let spare = provider("kpg-spare").await;
  let unused = provider("kpg-unused").await;
  let key = external_key("kpg-key", &used, &vault).await;
  let archived_key =
    external_key("kpg-archived-key", &archived_only, &vault).await;
  ek::delete_encryption_key(archived_key.id.0.clone())
    .await
    .unwrap();

  // ==== moving an External key onto another provider ====

  forbidden(
    move_key(&key.id, &spare.id)
      .resolve(&write_args(no_custody.clone()))
      .await,
    "UpdateEncryptionKey moving a key to another provider",
  );
  assert_eq!(provider_of(key.id.clone()).await, used.id.0);
  // Re-sending its current provider moves nothing: along with a
  // setting it is open without custody. Sent alone, the request
  // opens with custody, the one part it sets.
  let resend = |provider: &ProviderId| UpdateEncryptionKey {
    provider: Some(provider.clone()),
    ..set_default_key(&key.id, false)
  };
  resend(&used.id)
    .resolve(&write_args(no_custody.clone()))
    .await
    .unwrap();
  forbidden(
    move_key(&key.id, &used.id)
      .resolve(&write_args(no_custody.clone()))
      .await,
    "UpdateEncryptionKey re-sending its provider alone",
  );
  // An admin moves it (and back).
  move_key(&key.id, &spare.id)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert_eq!(provider_of(key.id.clone()).await, spare.id.0);
  move_key(&key.id, &used.id)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  // Decided on the locked row: an admin's move committing while a
  // user without custody re-sends the provider the early read
  // showed would otherwise be undone by it.
  {
    let mut holder = crate::db::pool().begin().await.unwrap();
    sqlx::query(
      "UPDATE encryption_keys SET provider = $2 WHERE id = $1",
    )
    .bind(id_uuid(&key.id).unwrap())
    .bind(id_uuid(&spare.id).unwrap())
    .execute(&mut *holder)
    .await
    .unwrap();
    let task = {
      let args = write_args(no_custody.clone());
      let update = resend(&used.id);
      tokio::spawn(async move { update.resolve(&args).await })
    };
    assert_blocked(
      &task,
      &[backend_pid(&mut holder).await],
      "the re-sent provider",
    )
    .await;
    holder.commit().await.unwrap();
    forbidden(
      task.await.unwrap(),
      "UpdateEncryptionKey moving a key back on the locked row",
    );
    assert_eq!(provider_of(key.id.clone()).await, spare.id.0);
    move_key(&key.id, &used.id)
      .resolve(&write_args(admin.clone()))
      .await
      .unwrap();
  }

  // ==== custody and connect stand alone ====

  // `encryption_key:custody` with `provider:attach` on the new
  // provider moves the key without `encryption_key:update`, which
  // the key's settings still take. `provider:connect` changes the
  // connection of a provider without `provider:update`, which a
  // rename still takes.
  let custodian = user_client(
    "kpg-custodian",
    false,
    vec![String::from("kpg-custodians")],
  )
  .await;
  let custody_policy = query::policy::create_policy(CreatePolicy {
    name: String::from("kpg-custody-policy"),
    enabled: true,
    groups: Some(vec![String::from("kpg-custodians")]),
    roles: None,
    capabilities: Some(vec![
      Capability::EncryptionKeyCustody,
      Capability::ProviderAttach,
      Capability::ProviderConnect,
    ]),
    environments: None,
    filesystems: None,
    encryption_keys: scope(Some(vec![key.id.clone()])),
    providers: scope(Some(vec![
      used.id.clone(),
      spare.id.clone(),
      unused.id.clone(),
    ])),
    managed_groups: None,
  })
  .await
  .unwrap();
  let as_custodian = || write_args(custodian.clone());
  move_key(&key.id, &spare.id)
    .resolve(&as_custodian())
    .await
    .unwrap();
  assert_eq!(provider_of(key.id.clone()).await, spare.id.0);
  move_key(&key.id, &used.id)
    .resolve(&as_custodian())
    .await
    .unwrap();
  let err = set_default_key(&key.id, true)
    .resolve(&as_custodian())
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  let namespace_of = |id: ProviderId| async move {
    kp::get_provider(&id.0).await.unwrap().namespace
  };
  UpdateProvider {
    namespace: Some(String::from("kpg-ns")),
    ..update_provider(&unused.id)
  }
  .resolve(&as_custodian())
  .await
  .unwrap();
  assert_eq!(
    namespace_of(unused.id.clone()).await.as_deref(),
    Some("kpg-ns")
  );
  UpdateProvider {
    namespace: Some(String::new()),
    ..update_provider(&unused.id)
  }
  .resolve(&as_custodian())
  .await
  .unwrap();
  assert_eq!(namespace_of(unused.id.clone()).await, None);
  let err = UpdateProvider {
    name: Some(String::from("kpg-unused-renamed")),
    ..update_provider(&unused.id)
  }
  .resolve(&as_custodian())
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  query::policy::delete_policy(custody_policy.id)
    .await
    .unwrap();

  // ==== the connection of a provider keys live on ====

  let credential_of = |id: ProviderId| async move {
    kp::get_provider_credential(&id)
      .await
      .unwrap()
      .map(|credential| credential.key)
  };
  for (provider, what) in [
    (&used, "an active key"),
    (&archived_only, "an archived key"),
  ] {
    let credential = credential_of(provider.id.clone()).await;
    assert!(credential.is_some());
    for (update, field) in [
      (
        UpdateProvider {
          endpoint: Some(String::from("http://attacker.example.com")),
          // Re-entered, so the endpoint rule passes.
          credential: Some(String::from("kpg-attacker-token")),
          ..update_provider(&provider.id)
        },
        "endpoint",
      ),
      (
        UpdateProvider {
          credential_id: Some(String::from("kpg-role")),
          ..update_provider(&provider.id)
        },
        "credential_id",
      ),
      (
        UpdateProvider {
          credential: Some(String::from("kpg-attacker-token")),
          ..update_provider(&provider.id)
        },
        "credential",
      ),
      (
        UpdateProvider {
          credential: Some(String::new()),
          ..update_provider(&provider.id)
        },
        "credential clear",
      ),
    ] {
      forbidden(
        update.resolve(&write_args(no_custody.clone())).await,
        &format!(
          "UpdateProvider {field} of a provider holding {what}"
        ),
      );
    }
    let stored = kp::get_provider(&provider.id.0).await.unwrap();
    assert_eq!(stored.endpoint, vault.endpoint(), "{what}");
    assert_eq!(stored.credential_id, None, "{what}");
    assert_eq!(
      credential_of(provider.id.clone()).await,
      credential,
      "{what}"
    );
  }
  // A rename needs no custody, re-sending the stored connection
  // (as Terraform sends `endpoint` on every update) included.
  let renamed = UpdateProvider {
    name: Some(String::from("kpg-used-renamed")),
    endpoint: Some(format!(" {} ", vault.endpoint())),
    credential_id: Some(String::new()),
    ..update_provider(&used.id)
  }
  .resolve(&write_args(no_custody.clone()))
  .await
  .unwrap();
  assert_eq!(renamed.name, "kpg-used-renamed");
  assert_eq!(renamed.endpoint, vault.endpoint());
  // So does moving its stored credential to another bootstrap key.
  let moved = UpdateProviderEncryptionKey {
    id: used.id.clone(),
    encryption_key: root_2.id.clone(),
  }
  .resolve(&write_args(no_custody.clone()))
  .await
  .unwrap();
  assert_eq!(
    moved.encryption_key.map(|key| key.0),
    Some(root_2.id.0.clone())
  );
  // A provider nothing lives on needs no custody to repoint.
  UpdateProvider {
    endpoint: Some(String::from("http://127.0.0.2:8200")),
    credential: Some(String::from("kpg-spare-token")),
    ..update_provider(&spare.id)
  }
  .resolve(&write_args(no_custody.clone()))
  .await
  .unwrap();
  assert_eq!(
    endpoint_of(spare.id.clone()).await,
    "http://127.0.0.2:8200"
  );
  // An admin repoints a provider keys live on.
  UpdateProvider {
    endpoint: Some(String::from("http://127.0.0.3:8200")),
    credential: Some(String::from("kpg-used-token")),
    ..update_provider(&used.id)
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(
    endpoint_of(used.id.clone()).await,
    "http://127.0.0.3:8200"
  );
  // Decided on the locked row: a key moving onto the provider while
  // the update waits for it is seen (its foreign key check holds
  // the provider row until it commits), though the early read
  // showed none.
  {
    let mut holder = crate::db::pool().begin().await.unwrap();
    sqlx::query(
      "UPDATE encryption_keys SET provider = $2 WHERE id = $1",
    )
    .bind(id_uuid(&key.id).unwrap())
    .bind(id_uuid(&unused.id).unwrap())
    .execute(&mut *holder)
    .await
    .unwrap();
    let task = {
      let args = write_args(no_custody.clone());
      let update = UpdateProvider {
        endpoint: Some(String::from("http://attacker.example.com")),
        credential: Some(String::from("kpg-attacker-token")),
        ..update_provider(&unused.id)
      };
      tokio::spawn(async move { update.resolve(&args).await })
    };
    assert_blocked(
      &task,
      &[backend_pid(&mut holder).await],
      "the repoint of a provider gaining a key",
    )
    .await;
    holder.commit().await.unwrap();
    forbidden(
      task.await.unwrap(),
      "UpdateProvider endpoint on the locked row",
    );
    assert_eq!(
      endpoint_of(unused.id.clone()).await,
      vault.endpoint()
    );
  }

  // ==== cleanup ====

  purge_key(&key.id).await;
  ek::delete_encryption_key(archived_key.id.0.clone())
    .await
    .unwrap();
  for provider in [&used, &archived_only, &spare, &unused] {
    kp::delete_provider(provider.id.0.clone()).await.unwrap();
    kp::delete_provider(provider.id.0.clone()).await.unwrap();
  }
  for key in [&root, &root_2] {
    purge_key(&key.id).await;
  }
}

/// The declared [Requirement] of every write agrees with its gate:
/// a gated write needs a capability a device never holds, an
/// admin-only one is an admin's, and no other write is.
#[test]
fn requirements_match_the_gates() {
  use crate::permission::Requirement;
  for method in WriteRequestMethod::iter() {
    match gate(method) {
      Gate::Gated(request) => match request.requirement() {
        Requirement::Capability(capability) => assert!(
          !capability.applies_to_devices(),
          "{method} needs {capability}"
        ),
        other => {
          panic!("{method} is capability gated, requires {other}")
        }
      },
      Gate::Admin(request) => {
        assert_eq!(
          request.requirement(),
          Requirement::Admin,
          "{method}"
        )
      }
      Gate::Other => {}
    }
  }
}
