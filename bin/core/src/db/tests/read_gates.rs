use cicada_client::{
  api::{read::*, write::CreateDevice},
  entities::{
    checkpoint::{CheckpointId, CheckpointTarget},
    device::DeviceId,
    encryption_key::EncryptionKeyId,
    filesystem_provider::FilesystemProviderId,
    key_provider::KeyProviderId,
    onboarding_key::OnboardingKeyId,
    secret::SecretId,
    secret_mapping::SecretMappingId,
    secret_provider::SecretProviderId,
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;
use strum::IntoEnumIterator as _;

use super::*;
use crate::{
  api::read::{ReadRequest, ReadRequestMethod},
  auth::middleware::Client,
};

/// What a read request checks before it touches any row, like
/// the write requests' [Gate](super::admin_gates).
enum ReadGate {
  /// `admin_only()` first thing: a user without admin and every
  /// other client kind get 403 before any lookup. Carries a request
  /// whose ids do not exist.
  Admin(ReadRequest),
  /// `super_admin_only()` first thing: a plain admin gets 403 too.
  SuperAdmin(ReadRequest),
  /// `users_only()` (or `as_user()`, for the caller's own keys and
  /// tokens) first thing: any user passes, devices, onboarding keys
  /// and recovery keys get 403. The instance metadata (providers,
  /// encryption keys, secret mappings, counts, search) devices have
  /// no business enumerating, and checkpoint history.
  Users(ReadRequest),
  /// Open to devices: scoped by the caller's filesystem / secret
  /// permission (covered by the permission, guard and archive
  /// suites), bound to the caller's own session (device public key
  /// info, api token info), or public (version, core info).
  Other,
}

/// The gate of every read request, as an exhaustive match: a new
/// request fails to compile here until it is classified, and a
/// gated one must bring a request for [read_gate_suite] to send.
fn read_gate(method: ReadRequestMethod) -> ReadGate {
  use ReadGate::{Admin, Other, SuperAdmin, Users};
  use ReadRequest as R;
  use ReadRequestMethod as M;

  // No id below exists: the gate must fire before the lookup
  // would 404 (a 404 would be an existence oracle).
  let checkpoint = || CheckpointId::from_u128(1);
  let device = || DeviceId::from_u128(1);
  let key = || EncryptionKeyId::from_u128(1);
  let fs_provider = || FilesystemProviderId::from_u128(1);
  let key_provider = || KeyProviderId::from_u128(1);
  let onboarding_key = || OnboardingKeyId::from_u128(1);
  let secret = || SecretId::from_u128(1);
  let mapping = || SecretMappingId::from_u128(1);
  let secret_provider = || SecretProviderId::from_u128(1);
  let user = || UserId::from_u128(1).0.to_string();

  match method {
    M::GetVersion | M::GetCoreInfo => Other,
    M::GetUsername => {
      Users(R::GetUsername(GetUsername { user_id: user() }))
    }
    M::Search => Users(R::Search(Search {
      keyword: String::from("read-gate"),
    })),
    M::GetCounts => Users(R::GetCounts(GetCounts {})),
    M::ListArchive => Users(R::ListArchive(ListArchive {})),
    // ==== GROUP ====
    M::ListGroups => Admin(R::ListGroups(ListGroups {
      terms: Vec::new(),
      limit: None,
      page: None,
    })),
    // ==== USER ====
    M::ListUsers => Admin(R::ListUsers(ListUsers {
      terms: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::GetUser => Admin(R::GetUser(GetUser { id: user() })),
    // ==== DEVICE ====
    M::ListDevices => Admin(R::ListDevices(ListDevices {
      terms: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::GetDevice => Admin(R::GetDevice(GetDevice { id: device() })),
    // Device clients only (a user gets 403): its own keys.
    M::GetDevicePublicKeyInfo => Other,
    // ==== ONBOARDING KEY ====
    M::ListOnboardingKeys => {
      Admin(R::ListOnboardingKeys(ListOnboardingKeys {
        terms: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }))
    }
    M::GetOnboardingKey => {
      Admin(R::GetOnboardingKey(GetOnboardingKey {
        id: onboarding_key(),
      }))
    }
    M::ListRecoveryKeys => {
      Admin(R::ListRecoveryKeys(ListRecoveryKeys {
        device: device(),
      }))
    }
    // ==== POLICY ====
    M::ListPolicies => Admin(R::ListPolicies(ListPolicies {
      terms: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::GetPolicy => Admin(R::GetPolicy(GetPolicy {
      id: String::from("read-gate-policy"),
    })),
    // ==== FILESYSTEM / NODE ====
    M::ListFilesystems
    | M::GetFilesystem
    | M::ListArchivedFilesystems
    | M::ListNodes
    | M::GetNode
    | M::GetNodeInfo
    | M::FindNode
    | M::FindNodeMetadata
    | M::FindNodeWithPath
    | M::GetFilesystemFiles
    | M::ListArchivedNodes => Other,
    // ==== CHECKPOINT ====
    // History is for users granted the target; devices read the
    // current contents only.
    M::ListCheckpoints => {
      Users(R::ListCheckpoints(ListCheckpoints {
        target: CheckpointTarget::Secret(secret()),
        terms: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }))
    }
    M::GetCheckpoint => {
      Users(R::GetCheckpoint(GetCheckpoint { id: checkpoint() }))
    }
    M::GetCheckpointInfo => {
      Users(R::GetCheckpointInfo(GetCheckpointInfo {
        id: checkpoint(),
      }))
    }
    // ==== ENVIRONMENT / SECRET ====
    M::ListEnvironments
    | M::GetEnvironment
    | M::ListArchivedEnvironments
    | M::GetSecret
    | M::FindSecret
    | M::GetEnvironmentEnvFile
    | M::GetEnvironmentSecrets
    | M::GetEnvironmentsFingerprint
    | M::ListArchivedSecrets => Other,
    M::ListSecrets => Users(R::ListSecrets(ListSecrets {
      environments: Vec::new(),
      terms: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::GetSecretInfo => {
      Users(R::GetSecretInfo(GetSecretInfo { id: secret() }))
    }
    // ==== SECRET MAPPING ====
    M::ListSecretMappings => {
      Users(R::ListSecretMappings(ListSecretMappings {
        terms: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
        provider: None,
        environment: None,
      }))
    }
    M::GetSecretMapping => {
      Users(R::GetSecretMapping(GetSecretMapping { id: mapping() }))
    }
    // ==== SECRET PROVIDER ====
    M::ListSecretProviders => {
      Users(R::ListSecretProviders(ListSecretProviders {
        terms: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }))
    }
    M::ListArchivedSecretProviders => Admin(
      R::ListArchivedSecretProviders(ListArchivedSecretProviders {
        terms: Vec::new(),
        limit: None,
        page: None,
      }),
    ),
    M::GetSecretProvider => {
      Users(R::GetSecretProvider(GetSecretProvider {
        id: secret_provider(),
      }))
    }
    // ==== FILESYSTEM PROVIDER ====
    M::ListFilesystemProviders => {
      Users(R::ListFilesystemProviders(ListFilesystemProviders {
        terms: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }))
    }
    M::ListArchivedFilesystemProviders => {
      Admin(R::ListArchivedFilesystemProviders(
        ListArchivedFilesystemProviders {
          terms: Vec::new(),
          limit: None,
          page: None,
        },
      ))
    }
    M::GetFilesystemProvider => {
      Users(R::GetFilesystemProvider(GetFilesystemProvider {
        id: fs_provider(),
      }))
    }
    // ==== KEY PROVIDER ====
    M::ListKeyProviders => {
      Users(R::ListKeyProviders(ListKeyProviders {
        terms: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }))
    }
    M::ListArchivedKeyProviders => {
      Admin(R::ListArchivedKeyProviders(ListArchivedKeyProviders {
        terms: Vec::new(),
        limit: None,
        page: None,
      }))
    }
    M::GetKeyProvider => {
      Users(R::GetKeyProvider(GetKeyProvider { id: key_provider() }))
    }
    // ==== LOGIN PROVIDER / TRUSTED ISSUER ====
    M::ListLoginProviders => {
      SuperAdmin(R::ListLoginProviders(ListLoginProviders {}))
    }
    M::ListTrustedIssuers => {
      SuperAdmin(R::ListTrustedIssuers(ListTrustedIssuers {}))
    }
    // Ids and names only: an admin's.
    M::ListTrustedIssuerRules => {
      Admin(R::ListTrustedIssuerRules(ListTrustedIssuerRules {}))
    }
    // ==== ENCRYPTION KEY ====
    M::ListEncryptionKeys => {
      Users(R::ListEncryptionKeys(ListEncryptionKeys {
        terms: Vec::new(),
        provider: None,
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }))
    }
    M::ListArchivedEncryptionKeys => Admin(
      R::ListArchivedEncryptionKeys(ListArchivedEncryptionKeys {
        terms: Vec::new(),
        limit: None,
        page: None,
      }),
    ),
    M::GetEncryptionKey => {
      Users(R::GetEncryptionKey(GetEncryptionKey { id: key() }))
    }
    M::GetEncryptionKeyUsage => {
      Admin(R::GetEncryptionKeyUsage(GetEncryptionKeyUsage {
        id: key(),
      }))
    }
    M::WrapKey => Users(R::WrapKey(WrapKey {
      key: key().0.to_string(),
      plaintext: String::new(),
      context: String::new(),
    })),
    M::UnwrapKey => Users(R::UnwrapKey(UnwrapKey {
      key: key().0.to_string(),
      blob: String::new(),
      context: String::new(),
    })),
    // ==== API KEY / SIGNING KEY / API TOKEN ====
    M::ListApiKeys => Users(R::ListApiKeys(ListApiKeys {
      terms: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::ListSigningKeys => {
      Users(R::ListSigningKeys(ListSigningKeys {
        terms: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }))
    }
    M::ListApiTokens => {
      Users(R::ListApiTokens(ListApiTokens::default()))
    }
    // Acts on the presented token only (400 without one).
    M::GetApiTokenInfo => Other,
    // ==== LOG ====
    M::ListLogs => Admin(R::ListLogs(ListLogs {
      operations: Vec::new(),
      actors: Vec::new(),
      targets: Vec::new(),
      involving: Vec::new(),
      target_kinds: Vec::new(),
      target_names: Vec::new(),
      ips: Vec::new(),
      methods: Vec::new(),
      failed: None,
      terms: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::GetActivity => Admin(R::GetActivity(GetActivity::default())),
  }
}

/// Every gated read, walked from [ReadRequestMethod] and classified
/// by [read_gate]: refused (403) for a device, for a user without
/// admin on the admin reads — even when a policy grants their group
/// every filesystem and environment with write — and for a plain
/// admin on the super admin reads. The refusal comes before any
/// lookup (none of the ids exist, a 404 would be an existence
/// oracle). The lowest client each class lets through is not
/// refused, so the classification is the resolvers' real gate in
/// both directions.
pub(super) async fn read_gate_suite() {
  let policy = query::policy::create_policy(CreatePolicy {
    encryption_keys: None,
    all_encryption_keys: true,
    name: String::from("read-gate-all-policy"),
    enabled: true,
    groups: Some(vec![String::from("read-gate-group")]),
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
    "read-gate-user",
    false,
    vec![String::from("read-gate-group")],
  )
  .await;
  let admin = user_client("read-gate-admin", true, Vec::new()).await;
  let super_admin = super_admin_client("read-gate-super").await;
  let device = Client::Device(
    query::device::create_device(CreateDevice {
      name: String::from("read-gate-device"),
      public_keys: vec![test_public_key("read-gate-device-pk")],
      enabled: true,
      groups: vec![String::from("read-gate-group")],
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    })
    .await
    .unwrap(),
  );

  let status = async |request: &ReadRequest, client: &Client| {
    request
      .clone()
      .resolve(&read_args(client.clone()))
      .await
      .err()
      .map(|e| e.status)
  };
  let refuse =
    async |request: &ReadRequest, label, client: &Client| {
      let method = ReadRequestMethod::from(request);
      assert_eq!(
        status(request, client).await,
        Some(StatusCode::FORBIDDEN),
        "{method} must refuse a {label}"
      );
    };
  let pass = async |request: &ReadRequest, label, client: &Client| {
    let method = ReadRequestMethod::from(request);
    assert_ne!(
      status(request, client).await,
      Some(StatusCode::FORBIDDEN),
      "{method} must let a {label} through its gate"
    );
  };

  let (mut admin_gated, mut super_admin_gated, mut users_gated) =
    (0, 0, 0);
  for method in ReadRequestMethod::iter() {
    match read_gate(method) {
      ReadGate::Admin(request) => {
        admin_gated += 1;
        refuse(&request, "user", &user).await;
        refuse(&request, "device", &device).await;
        pass(&request, "plain admin", &admin).await;
      }
      ReadGate::SuperAdmin(request) => {
        super_admin_gated += 1;
        refuse(&request, "user", &user).await;
        refuse(&request, "device", &device).await;
        refuse(&request, "plain admin", &admin).await;
        pass(&request, "super admin", &super_admin).await;
      }
      ReadGate::Users(request) => {
        users_gated += 1;
        refuse(&request, "device", &device).await;
        pass(&request, "user", &user).await;
      }
      ReadGate::Other => {}
    }
  }
  // The walk covered the whole gated surface (update the counts
  // along with [read_gate]).
  assert_eq!(admin_gated, 18);
  assert_eq!(super_admin_gated, 2);
  assert_eq!(users_gated, 24);

  query::policy::delete_policy(policy.id).await.unwrap();
}

/// The api docs' "who may call what" table names every admin-only
/// read and every super-admin-only one in its row, and the admin
/// reads row names no read the resolvers let others through.
#[test]
fn api_docs_name_the_gated_reads() {
  let docs =
    include_str!("../../../../../docsite/docs/ecosystem/api.md");
  // The label cell is padded to the column's width (prettier), so
  // only the pipe after the padding tells the row.
  let row = |label: &str| {
    let start = format!("| {label}");
    docs
      .lines()
      .find(|line| {
        line
          .strip_prefix(&start)
          .is_some_and(|rest| rest.trim_start().starts_with('|'))
      })
      .unwrap_or_else(|| panic!("api.md has no '{label}' row"))
  };
  let admin = row("Admin only (reads)");
  let super_admin = row("Super admin only");
  let (mut missing, mut misplaced) = (Vec::new(), Vec::new());
  for method in ReadRequestMethod::iter() {
    let named = |row: &str| row.contains(&format!("`{method}`"));
    match read_gate(method) {
      ReadGate::Admin(_) if !named(admin) => missing.push(method),
      ReadGate::SuperAdmin(_) if !named(super_admin) => {
        missing.push(method)
      }
      ReadGate::Admin(_) | ReadGate::SuperAdmin(_) => {}
      _ if named(admin) => misplaced.push(method),
      _ => {}
    }
  }
  assert!(
    missing.is_empty() && misplaced.is_empty(),
    "api.md 'Who may call what': gated reads missing from their row: {missing:?}; in the admin reads row but not admin-only: {misplaced:?}"
  );
}
