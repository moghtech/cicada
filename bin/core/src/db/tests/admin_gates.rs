use cicada_client::{
  api::{write::*, ws::DeviceCommand},
  entities::{
    CheckpointingMode,
    checkpoint::CheckpointId,
    device::DeviceId,
    encryption_key::{EncryptionKeyId, EncryptionKeyKind},
    filesystem::FilesystemId,
    filesystem_provider::{
      FilesystemProviderId, FilesystemProviderKind,
    },
    key_provider::{KeyProviderId, KeyProviderKind},
    login_provider::LoginProviderId,
    onboarding_key::OnboardingKeyId,
    policy::PolicyId,
    recovery_key::RecoveryKeyId,
    secret_mapping::{SecretMappingId, SecretMappingMode},
    secret_provider::{SecretProviderId, SecretProviderKind},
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
  /// `admin_only()` first thing (CreateDevice: `not_device()` +
  /// `only_admin_users()`, which let onboarding keys through as
  /// well): a user without admin and a device get 403 before any
  /// lookup. Carries a request whose ids do not exist, and whose
  /// create bodies name `gatecheck-*` rows.
  Admin(WriteRequest),
  /// `super_admin_only()` first thing: a plain admin gets 403 too.
  SuperAdmin(WriteRequest),
  /// Gated by the caller's scope (filesystem / secret permission),
  /// its own session (device keys, api tokens, recovery), its
  /// ownership (api keys) or, for UpdateFilesystem, conditionally
  /// on the fields it changes. Covered by their own suites
  /// (guards, archive, devices, tokens, recovery keys and
  /// [filesystem_update_gate_suite]).
  Other,
}

/// The gate of every write request, as an exhaustive match: a new
/// request fails to compile here until it is classified, and an
/// admin-only one must bring a request for [admin_gate_suite] to
/// send.
fn gate(method: WriteRequestMethod) -> Gate {
  use Gate::{Admin, Other, SuperAdmin};
  use WriteRequest as R;
  use WriteRequestMethod as M;

  // No id below exists: the gate must fire before the lookup
  // would 404 (a 404 would be an existence oracle).
  let checkpoint = || CheckpointId::from_u128(1);
  let device = || DeviceId::from_u128(1);
  let key = || EncryptionKeyId::from_u128(1);
  let environment = || EnvironmentId::from_u128(1);
  let filesystem = || FilesystemId::from_u128(1);
  let fs_provider = || FilesystemProviderId::from_u128(1);
  let key_provider = || KeyProviderId::from_u128(1);
  let login_provider = || LoginProviderId::from_u128(1);
  let onboarding_key = || OnboardingKeyId::from_u128(1);
  let policy = || PolicyId::from_u128(1);
  let recovery_key = || RecoveryKeyId::from_u128(1);
  let mapping = || SecretMappingId::from_u128(1);
  let secret_provider = || SecretProviderId::from_u128(1);
  let user = || UserId::from_u128(1);
  let name = |name: &str| format!("gatecheck-{name}");

  match method {
    // ==== USER ====
    M::CreateUser => Admin(R::CreateUser(CreateUser {
      username: name("user"),
      password: None,
      avatar: None,
      enabled: true,
      groups: Some(vec![name("group")]),
      admin: Some(true),
      super_admin: None,
      cidr_whitelist: None,
    })),
    M::UpdateUser => Admin(R::UpdateUser(UpdateUser {
      id: user(),
      username: Some(name("renamed-user")),
      enabled: None,
      groups: None,
      admin: Some(true),
      super_admin: None,
      cidr_whitelist: None,
    })),
    M::DeleteUser => Admin(R::DeleteUser(DeleteUser { id: user() })),
    M::BatchDeleteUsers => {
      Admin(R::BatchDeleteUsers(BatchDeleteUsers {
        ids: vec![user()],
      }))
    }

    // ==== DEVICE ====
    M::CreateDevice => Admin(R::CreateDevice(CreateDevice {
      name: name("device"),
      public_keys: vec![name("device-pk")],
      enabled: true,
      groups: vec![name("group")],
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
    })),
    M::UpdateDevice => Admin(R::UpdateDevice(UpdateDevice {
      id: device(),
      name: Some(name("renamed-device")),
      public_keys: None,
      enabled: None,
      groups: Some(vec![name("group")]),
      cidr_whitelist: None,
      key_max_age_secs: None,
    })),
    M::DeleteDevice => {
      Admin(R::DeleteDevice(DeleteDevice { id: device() }))
    }
    M::BatchDeleteDevices => {
      Admin(R::BatchDeleteDevices(BatchDeleteDevices {
        ids: vec![device()],
      }))
    }
    M::SendDeviceCommand => {
      Admin(R::SendDeviceCommand(SendDeviceCommand {
        device: device(),
        command: DeviceCommand::RotateKey {},
      }))
    }
    // The device's own session.
    M::AddDevicePublicKey | M::RetireOtherDevicePublicKeys => Other,

    // ==== ONBOARDING KEY ====
    M::CreateOnboardingKey => {
      Admin(R::CreateOnboardingKey(CreateOnboardingKey {
        name: name("onboarding-key"),
        private_key: None,
        enabled: true,
        expires: 0,
        device_key_max_age_secs: 0,
        groups: Some(vec![name("group")]),
        cidr_whitelist: None,
      }))
    }
    M::UpdateOnboardingKey => {
      Admin(R::UpdateOnboardingKey(UpdateOnboardingKey {
        id: onboarding_key(),
        name: Some(name("renamed-onboarding-key")),
        public_key: None,
        enabled: None,
        groups: None,
        cidr_whitelist: None,
        device_key_max_age_secs: None,
      }))
    }
    M::DeleteOnboardingKey => {
      Admin(R::DeleteOnboardingKey(DeleteOnboardingKey {
        id: onboarding_key(),
      }))
    }
    M::BatchDeleteOnboardingKeys => {
      Admin(R::BatchDeleteOnboardingKeys(BatchDeleteOnboardingKeys {
        ids: vec![onboarding_key()],
      }))
    }

    // ==== RECOVERY KEY ====
    M::CreateRecoveryKey => {
      Admin(R::CreateRecoveryKey(CreateRecoveryKey {
        device: device(),
        expires: 0,
      }))
    }
    M::DeleteRecoveryKey => {
      Admin(R::DeleteRecoveryKey(DeleteRecoveryKey {
        id: recovery_key(),
      }))
    }
    M::BatchDeleteRecoveryKeys => {
      Admin(R::BatchDeleteRecoveryKeys(BatchDeleteRecoveryKeys {
        ids: vec![recovery_key()],
      }))
    }
    // The recovery key's own session.
    M::RecoverDevice => Other,

    // ==== FILESYSTEM ====
    M::CreateFilesystem => {
      Admin(R::CreateFilesystem(filesystem_body(&name("fs"))))
    }
    M::RefreshFilesystem => {
      Admin(R::RefreshFilesystem(RefreshFilesystem {
        id: filesystem(),
      }))
    }
    // Conditional (source / key changes take an admin), see
    // [filesystem_update_gate_suite].
    M::UpdateFilesystem => Other,
    // Filesystem write permission.
    M::DeleteFilesystem
    | M::BatchDeleteFilesystems
    | M::RestoreFilesystem
    | M::BatchRestoreFilesystems => Other,

    // ==== NODE ==== (filesystem permission)
    M::CreateNode
    | M::UpdateNode
    | M::UpdateNodeData
    | M::UpdateNodeDataBytes
    | M::RotateNodeEnvelopeKey
    | M::MoveNode
    | M::CopyNode
    | M::DeleteNode
    | M::BatchDeleteNodes
    | M::RestoreNode
    | M::BatchRestoreNodes => Other,

    // ==== CHECKPOINT ====
    M::UpdateCheckpoint => {
      Admin(R::UpdateCheckpoint(UpdateCheckpoint {
        id: checkpoint(),
        name: Some(name("checkpoint")),
        description: None,
      }))
    }
    M::UpdateCheckpointEncryptionKey => {
      Admin(R::UpdateCheckpointEncryptionKey(
        UpdateCheckpointEncryptionKey {
          id: checkpoint(),
          encryption_key: key(),
        },
      ))
    }
    M::RotateCheckpointEnvelopeKey => {
      Admin(R::RotateCheckpointEnvelopeKey(
        RotateCheckpointEnvelopeKey { id: checkpoint() },
      ))
    }
    M::DeleteCheckpoint => {
      Admin(R::DeleteCheckpoint(DeleteCheckpoint {
        id: checkpoint(),
      }))
    }
    M::BatchDeleteCheckpoints => {
      Admin(R::BatchDeleteCheckpoints(BatchDeleteCheckpoints {
        ids: vec![checkpoint()],
      }))
    }

    // ==== ENVIRONMENT ====
    M::CreateEnvironment => {
      Admin(R::CreateEnvironment(CreateEnvironment {
        name: name("env"),
        parent: None,
        description: String::new(),
        encryption_key: None,
      }))
    }
    M::UpdateEnvironment => {
      Admin(R::UpdateEnvironment(UpdateEnvironment {
        id: environment(),
        name: Some(name("renamed-env")),
        parent: None,
        description: None,
        encryption_key: None,
      }))
    }
    M::DeleteEnvironment => {
      Admin(R::DeleteEnvironment(DeleteEnvironment {
        id: environment(),
      }))
    }
    M::BatchDeleteEnvironments => {
      Admin(R::BatchDeleteEnvironments(BatchDeleteEnvironments {
        ids: vec![environment()],
      }))
    }
    M::RestoreEnvironment => {
      Admin(R::RestoreEnvironment(RestoreEnvironment {
        id: environment(),
      }))
    }
    M::BatchRestoreEnvironments => {
      Admin(R::BatchRestoreEnvironments(BatchRestoreEnvironments {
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

    // ==== FILESYSTEM PROVIDER ====
    M::CreateFilesystemProvider => {
      Admin(R::CreateFilesystemProvider(CreateFilesystemProvider {
        name: name("fp"),
        kind: Some(FilesystemProviderKind::Git),
        endpoint: String::from("https://git.gatecheck.invalid"),
        poll_interval_secs: None,
        credential: None,
        encryption_key: None,
        token_path: None,
      }))
    }
    M::UpdateFilesystemProvider => {
      Admin(R::UpdateFilesystemProvider(UpdateFilesystemProvider {
        id: fs_provider(),
        name: Some(name("renamed-fp")),
        endpoint: None,
        poll_interval_secs: None,
        credential: None,
        encryption_key: None,
        token_path: None,
        clear_credential: None,
      }))
    }
    M::UpdateFilesystemProviderEncryptionKey => {
      Admin(R::UpdateFilesystemProviderEncryptionKey(
        UpdateFilesystemProviderEncryptionKey {
          id: fs_provider(),
          encryption_key: key(),
        },
      ))
    }
    M::RotateFilesystemProviderEnvelopeKey => {
      Admin(R::RotateFilesystemProviderEnvelopeKey(
        RotateFilesystemProviderEnvelopeKey { id: fs_provider() },
      ))
    }
    M::RefreshFilesystemProvider => {
      Admin(R::RefreshFilesystemProvider(RefreshFilesystemProvider {
        id: fs_provider(),
      }))
    }
    M::TestFilesystemProvider => {
      Admin(R::TestFilesystemProvider(TestFilesystemProvider {
        id: fs_provider(),
        repo: String::from("org/repo"),
      }))
    }
    M::DeleteFilesystemProvider => {
      Admin(R::DeleteFilesystemProvider(DeleteFilesystemProvider {
        id: fs_provider(),
      }))
    }
    M::BatchDeleteFilesystemProviders => {
      Admin(R::BatchDeleteFilesystemProviders(
        BatchDeleteFilesystemProviders {
          ids: vec![fs_provider()],
        },
      ))
    }
    M::RestoreFilesystemProvider => {
      Admin(R::RestoreFilesystemProvider(RestoreFilesystemProvider {
        id: fs_provider(),
      }))
    }
    M::BatchRestoreFilesystemProviders => {
      Admin(R::BatchRestoreFilesystemProviders(
        BatchRestoreFilesystemProviders {
          ids: vec![fs_provider()],
        },
      ))
    }

    // ==== SECRET MAPPING ====
    M::CreateSecretMapping => {
      Admin(R::CreateSecretMapping(CreateSecretMapping {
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
      Admin(R::UpdateSecretMapping(UpdateSecretMapping {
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
      Admin(R::TestSecretMapping(TestSecretMapping { id: mapping() }))
    }
    M::DeleteSecretMapping => {
      Admin(R::DeleteSecretMapping(DeleteSecretMapping {
        id: mapping(),
      }))
    }
    M::BatchDeleteSecretMappings => {
      Admin(R::BatchDeleteSecretMappings(BatchDeleteSecretMappings {
        ids: vec![mapping()],
      }))
    }

    // ==== SECRET PROVIDER ====
    M::CreateSecretProvider => {
      Admin(R::CreateSecretProvider(CreateSecretProvider {
        name: name("sp"),
        kind: SecretProviderKind::Vault,
        endpoint: String::from("https://vault.gatecheck.invalid"),
        auth_endpoint: None,
        credential_id: None,
        credential: None,
        encryption_key: None,
        token_path: Some(String::from("/run/secrets/gatecheck")),
        cache_ttl_secs: None,
      }))
    }
    M::UpdateSecretProvider => {
      Admin(R::UpdateSecretProvider(UpdateSecretProvider {
        id: secret_provider(),
        name: Some(name("renamed-sp")),
        endpoint: None,
        auth_endpoint: None,
        credential_id: None,
        credential: None,
        encryption_key: None,
        token_path: None,
        cache_ttl_secs: None,
      }))
    }
    M::UpdateSecretProviderEncryptionKey => {
      Admin(R::UpdateSecretProviderEncryptionKey(
        UpdateSecretProviderEncryptionKey {
          id: secret_provider(),
          encryption_key: key(),
        },
      ))
    }
    M::RotateSecretProviderEnvelopeKey => {
      Admin(R::RotateSecretProviderEnvelopeKey(
        RotateSecretProviderEnvelopeKey {
          id: secret_provider(),
        },
      ))
    }
    M::TestSecretProvider => {
      Admin(R::TestSecretProvider(TestSecretProvider {
        id: secret_provider(),
      }))
    }
    M::DeleteSecretProvider => {
      Admin(R::DeleteSecretProvider(DeleteSecretProvider {
        id: secret_provider(),
      }))
    }
    M::BatchDeleteSecretProviders => Admin(
      R::BatchDeleteSecretProviders(BatchDeleteSecretProviders {
        ids: vec![secret_provider()],
      }),
    ),
    M::RestoreSecretProvider => {
      Admin(R::RestoreSecretProvider(RestoreSecretProvider {
        id: secret_provider(),
      }))
    }
    M::BatchRestoreSecretProviders => Admin(
      R::BatchRestoreSecretProviders(BatchRestoreSecretProviders {
        ids: vec![secret_provider()],
      }),
    ),

    // ==== KEY PROVIDER ====
    M::CreateKeyProvider => {
      Admin(R::CreateKeyProvider(CreateKeyProvider {
        name: name("kp"),
        kind: KeyProviderKind::Vault,
        endpoint: String::from("https://vault.gatecheck.invalid"),
        auth_endpoint: None,
        kms_id: None,
        credential_id: None,
        credential: None,
        certificate: None,
        certificate_key: None,
        encryption_key: None,
        token_path: Some(String::from("/run/secrets/gatecheck")),
        certificate_path: None,
        certificate_key_path: None,
      }))
    }
    M::UpdateKeyProvider => {
      Admin(R::UpdateKeyProvider(UpdateKeyProvider {
        id: key_provider(),
        name: Some(name("renamed-kp")),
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
      }))
    }
    M::UpdateKeyProviderEncryptionKey => {
      Admin(R::UpdateKeyProviderEncryptionKey(
        UpdateKeyProviderEncryptionKey {
          id: key_provider(),
          encryption_key: key(),
        },
      ))
    }
    M::RotateKeyProviderEnvelopeKey => {
      Admin(R::RotateKeyProviderEnvelopeKey(
        RotateKeyProviderEnvelopeKey { id: key_provider() },
      ))
    }
    M::TestKeyProvider => {
      Admin(R::TestKeyProvider(TestKeyProvider {
        id: key_provider(),
      }))
    }
    M::DeleteKeyProvider => {
      Admin(R::DeleteKeyProvider(DeleteKeyProvider {
        id: key_provider(),
      }))
    }
    M::BatchDeleteKeyProviders => {
      Admin(R::BatchDeleteKeyProviders(BatchDeleteKeyProviders {
        ids: vec![key_provider()],
      }))
    }
    M::RestoreKeyProvider => {
      Admin(R::RestoreKeyProvider(RestoreKeyProvider {
        id: key_provider(),
      }))
    }
    M::BatchRestoreKeyProviders => {
      Admin(R::BatchRestoreKeyProviders(BatchRestoreKeyProviders {
        ids: vec![key_provider()],
      }))
    }

    // ==== LOGIN PROVIDER ====
    M::RotateLoginProviderEnvelopeKey => {
      SuperAdmin(R::RotateLoginProviderEnvelopeKey(
        RotateLoginProviderEnvelopeKey {
          id: login_provider(),
        },
      ))
    }

    // ==== ENCRYPTION KEY ====
    M::CreateEncryptionKey => {
      Admin(R::CreateEncryptionKey(CreateEncryptionKey {
        name: name("key"),
        kind: EncryptionKeyKind::Memory,
        key: None,
        path: None,
        provider: None,
        key_id: None,
        default: true,
        app: false,
        cipher: None,
      }))
    }
    M::UpdateEncryptionKey => {
      Admin(R::UpdateEncryptionKey(UpdateEncryptionKey {
        id: key(),
        name: Some(name("renamed-key")),
        path: None,
        provider: None,
        default: Some(true),
        app: None,
        cipher: None,
      }))
    }
    M::InitializeEncryptionKey => {
      Admin(R::InitializeEncryptionKey(InitializeEncryptionKey {
        id: key(),
        key: String::from("gatecheck-not-a-key"),
      }))
    }
    M::UninitializeEncryptionKey => {
      Admin(R::UninitializeEncryptionKey(UninitializeEncryptionKey {
        id: key(),
      }))
    }
    M::RotateEncryptionKey => {
      Admin(R::RotateEncryptionKey(RotateEncryptionKey {
        from: key(),
        to: EncryptionKeyId::from_u128(2),
      }))
    }
    M::DeleteEncryptionKey => {
      Admin(R::DeleteEncryptionKey(DeleteEncryptionKey { id: key() }))
    }
    M::BatchDeleteEncryptionKeys => {
      Admin(R::BatchDeleteEncryptionKeys(BatchDeleteEncryptionKeys {
        ids: vec![key()],
      }))
    }
    M::RestoreEncryptionKey => {
      Admin(R::RestoreEncryptionKey(RestoreEncryptionKey {
        id: key(),
      }))
    }
    M::BatchRestoreEncryptionKeys => {
      Admin(R::BatchRestoreEncryptionKeys(
        BatchRestoreEncryptionKeys { ids: vec![key()] },
      ))
    }

    // ==== POLICY ====
    // The worst case: a policy granting its own group everything.
    M::CreatePolicy => Admin(R::CreatePolicy(CreatePolicy {
      name: name("policy"),
      enabled: true,
      groups: Some(vec![name("group")]),
      filesystems: None,
      all_filesystems: true,
      environments: None,
      all_environments: true,
      filesystem_write: true,
      secret_write: true,
    })),
    M::UpdatePolicy => Admin(R::UpdatePolicy(UpdatePolicy {
      id: policy(),
      name: None,
      enabled: Some(true),
      groups: Some(vec![name("group")]),
      filesystems: None,
      all_filesystems: Some(true),
      environments: None,
      all_environments: Some(true),
      filesystem_write: Some(true),
      secret_write: Some(true),
    })),
    M::DeletePolicy => {
      Admin(R::DeletePolicy(DeletePolicy { id: policy() }))
    }
    M::BatchDeletePolicies => {
      Admin(R::BatchDeletePolicies(BatchDeletePolicies {
        ids: vec![policy()],
      }))
    }

    // ==== API KEY ==== (the owner or an admin, see auth.rs)
    M::UpdateApiKey | M::BatchDeleteApiKeys => Other,

    // ==== API TOKEN ==== (the api key / token session itself)
    M::CreateApiToken | M::RenewApiToken | M::RevokeApiToken => Other,
  }
}

/// Every admin-only write, walked from [WriteRequestMethod] and
/// classified by [gate]: refused (403) for a user without admin
/// and for a device — even when a policy grants their group every
/// filesystem and environment with write — and, for the super
/// admin ones, for a plain admin. The refusal comes before any
/// lookup (none of the ids exist, a 404 would be an existence
/// oracle), and none of the create bodies left a row behind.
pub(super) async fn admin_gate_suite() {
  // Scope must not stand in for admin: the refused clients hold a
  // policy granting everything, with write.
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("admin-gate-all-policy"),
    enabled: true,
    groups: Some(vec![String::from("admin-gate-group")]),
    filesystems: None,
    all_filesystems: true,
    environments: None,
    all_environments: true,
    filesystem_write: true,
    secret_write: true,
  })
  .await
  .unwrap();
  let user = user_client(
    "admin-gate-user",
    false,
    vec![String::from("admin-gate-group")],
  )
  .await;
  let admin = user_client("admin-gate-admin", true, Vec::new()).await;
  let device = Client::Device(
    query::device::create_device(CreateDevice {
      name: String::from("admin-gate-device"),
      public_keys: vec![String::from("admin-gate-device-pk")],
      enabled: true,
      groups: vec![String::from("admin-gate-group")],
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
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

  let (mut admin_gated, mut super_admin_gated) = (0, 0);
  for method in WriteRequestMethod::iter() {
    match gate(method) {
      Gate::Admin(request) => {
        admin_gated += 1;
        refuse(&request, "user", &user).await;
        refuse(&request, "device", &device).await;
      }
      Gate::SuperAdmin(request) => {
        super_admin_gated += 1;
        refuse(&request, "user", &user).await;
        refuse(&request, "device", &device).await;
        refuse(&request, "plain admin", &admin).await;
      }
      Gate::Other => {}
    }
  }
  // The walk covered the whole admin surface (update the counts
  // along with [gate]).
  assert_eq!(admin_gated, 75);
  assert_eq!(super_admin_gated, 1);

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
  assert!(found.secret_providers.is_empty());
  assert!(found.key_providers.is_empty());
  assert!(found.filesystem_providers.is_empty());
  assert!(found.secret_mappings.is_empty());

  query::policy::delete_policy(policy.id).await.unwrap();
}

/// The app key's conditional super admin gates: choosing it (create
/// or update with `app: true`, a re-run on the holder included),
/// unsetting it on the holder, rotating off it or off a key holding
/// a login provider's client secret, uninitializing it, and
/// archiving it. A plain admin still sets the default, sends
/// `app: false` to a non-holder (a no-op), and rotates and
/// uninitializes unrelated keys.
pub(super) async fn app_key_gate_suite() {
  let admin = user_client("app-gate-admin", true, Vec::new()).await;
  let super_admin = super_admin_client("app-gate-super").await;
  let previous_default =
    query::encryption_key::default_encryption_key()
      .await
      .unwrap();
  let k1 = seeded_memory_key("app-gate-k1", 101).await;
  let k2 = seeded_memory_key("app-gate-k2", 102).await;
  let k3 = seeded_memory_key("app-gate-k3", 103).await;
  fn forbidden<T>(result: mogh_error::Result<T>, what: &str) {
    match result {
      Ok(_) => panic!("{what} must refuse a plain admin"),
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
    name: String::from("app-gate-created"),
    kind: EncryptionKeyKind::Memory,
    key: None,
    path: None,
    provider: None,
    key_id: None,
    default: false,
    app: true,
    cipher: None,
  };
  forbidden(
    create.clone().resolve(&write_args(admin.clone())).await,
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
  let created = create
    .resolve(&write_args(super_admin.clone()))
    .await
    .unwrap();
  assert!(created.app);

  // Choosing it, also as a re-run on the holder, and unsetting it.
  forbidden(
    set_app_key(&k1.id, true)
      .resolve(&write_args(admin.clone()))
      .await,
    "UpdateEncryptionKey app: true",
  );
  assert!(!is_app(k1.id.clone()).await);
  let chosen = set_app_key(&k1.id, true)
    .resolve(&write_args(super_admin.clone()))
    .await
    .unwrap();
  assert!(chosen.app);
  assert!(!is_app(created.id.clone()).await);
  forbidden(
    set_app_key(&k1.id, true)
      .resolve(&write_args(admin.clone()))
      .await,
    "UpdateEncryptionKey app: true on the holder",
  );
  forbidden(
    set_app_key(&k1.id, false)
      .resolve(&write_args(admin.clone()))
      .await,
    "UpdateEncryptionKey app: false on the holder",
  );
  assert!(is_app(k1.id.clone()).await);
  // `false` on another key changes nothing: any admin.
  let untouched = set_app_key(&k2.id, false)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert!(!untouched.app);
  assert!(is_app(k1.id.clone()).await);
  // The default flag stays an admin's, on the app key too.
  let default = set_default_key(&k1.id, true)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert!(default.default && default.app);

  // Rotating off the app key; nothing moves when refused.
  forbidden(
    RotateEncryptionKey {
      from: k1.id.clone(),
      to: k2.id.clone(),
    }
    .resolve(&write_args(admin.clone()))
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
  crate::encryption::rotate_key_contents(&k1.id, &k3.id, Vec::new())
    .await
    .unwrap();
  forbidden(
    RotateEncryptionKey {
      from: k3.id.clone(),
      to: k2.id.clone(),
    }
    .resolve(&write_args(admin.clone()))
    .await,
    "RotateEncryptionKey from a key holding a client secret",
  );
  // An unrelated key rotates as before.
  RotateEncryptionKey {
    from: k2.id.clone(),
    to: k3.id.clone(),
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  crate::auth::login_provider::delete_provider(String::from(
    "appGateProvider1",
  ))
  .await
  .unwrap();

  // Uninitializing the app key (its app secrets go with it, for
  // everyone): a super admin's; other keys stay any admin's, and
  // an unknown id still answers `removed: false`.
  use cicada_client::api::write::UninitializeEncryptionKey;
  forbidden(
    UninitializeEncryptionKey { id: k1.id.clone() }
      .resolve(&write_args(admin.clone()))
      .await,
    "UninitializeEncryptionKey of the app key",
  );
  assert!(crate::encryption::encryption_keys().contains(&k1.id.0));
  let other = UninitializeEncryptionKey { id: k2.id.clone() }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert!(other.removed);
  let unknown = UninitializeEncryptionKey {
    id: EncryptionKeyId(String::from("not-a-key")),
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert!(!unknown.removed);
  let app = UninitializeEncryptionKey { id: k1.id.clone() }
    .resolve(&write_args(super_admin.clone()))
    .await
    .unwrap();
  assert!(app.removed);
  assert!(!crate::encryption::encryption_keys().contains(&k1.id.0));

  // Archiving the app key; archiving clears the flag.
  forbidden(
    DeleteEncryptionKey { id: k1.id.clone() }
      .resolve(&write_args(admin.clone()))
      .await,
    "DeleteEncryptionKey of the app key",
  );
  forbidden(
    BatchDeleteEncryptionKeys {
      ids: vec![k2.id.clone(), k1.id.clone()],
    }
    .resolve(&write_args(admin.clone()))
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
    .resolve(&write_args(super_admin.clone()))
    .await
    .unwrap();
  assert!(archived.archived.is_some() && !archived.app);
  // Unrelated keys archive as before.
  DeleteEncryptionKey { id: k2.id.clone() }
    .resolve(&write_args(admin.clone()))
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

/// UpdateFilesystem's conditional admin gate: filesystem write
/// permission covers the settings, but a source change
/// (provider / repo / git_ref / subpath / clear_source) or a key
/// change takes an admin — they control repository access and
/// re-key every node. Combining clear_source with source fields is
/// refused (400) before the gate.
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
    filesystems: Some(vec![fs.id.clone()]),
    all_filesystems: false,
    environments: None,
    all_environments: false,
    filesystem_write: false,
    secret_write: false,
  })
  .await
  .unwrap();
  let set_write = |filesystem_write: bool| {
    query::policy::update_policy(UpdatePolicy {
      id: policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      filesystems: None,
      all_filesystems: None,
      environments: None,
      all_environments: None,
      filesystem_write: Some(filesystem_write),
      secret_write: None,
    })
  };
  let update_fs = || UpdateFilesystem {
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

  // With filesystem write, the settings go through (a rename, and
  // back, so the fixture keeps its name).
  set_write(true).await.unwrap();
  let updated = as_member(UpdateFilesystem {
    checkpointing: Some(CheckpointingMode::Disabled),
    ..update_fs()
  })
  .await
  .unwrap();
  assert_eq!(updated.checkpointing, CheckpointingMode::Disabled);
  let renamed = as_member(UpdateFilesystem {
    name: Some(String::from("fs-gate-renamed")),
    ..update_fs()
  })
  .await
  .unwrap();
  assert_eq!(renamed.name, "fs-gate-renamed");
  as_member(UpdateFilesystem {
    name: Some(String::from("fs-gate")),
    ..update_fs()
  })
  .await
  .unwrap();

  // But a key change, and every source field (each on its own),
  // take an admin: FORBIDDEN, before any lookup (neither the
  // provider nor the key needs to exist).
  let provider = || Some(FilesystemProviderId::from_u128(1));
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
  // `clear_source: false` asks for nothing: settings only.
  as_member(UpdateFilesystem {
    clear_source: Some(false),
    checkpointing: Some(CheckpointingMode::Disabled),
    ..update_fs()
  })
  .await
  .unwrap();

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
