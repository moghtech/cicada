use cicada_client::{
  api::{read::*, write::CreateDevice},
  entities::{
    access::{AccessPrincipal, AccessTarget},
    checkpoint::{CheckpointId, CheckpointTarget},
    device::DeviceId,
    encryption_key::EncryptionKeyId,
    onboarding_key::OnboardingKeyId,
    provider::ProviderId,
    secret::SecretId,
    secret_mapping::SecretMappingId,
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
  /// `client.require(capability)` first thing, for a control-plane
  /// capability: a user whose policies grant data-plane capabilities
  /// alone and every other client kind get 403 before any lookup,
  /// a manager passes. Carries a request whose ids do not exist.
  ControlPlane(ReadRequest),
  /// `admin_only()` first thing: a manager (every capability, on
  /// every scope) gets 403 too.
  Admin(ReadRequest),
  /// `users_only()` (or `as_user()`, for the caller's own keys and
  /// tokens) first thing: any user passes, devices, onboarding keys
  /// and recovery keys get 403. The instance metadata (providers,
  /// encryption keys, secret mappings, counts, search) devices have
  /// no business enumerating, and checkpoint history.
  Users(ReadRequest),
  /// Open to devices: scoped by the caller's filesystem / secret
  /// permission (covered by the permission, guard and archive
  /// suites), bound to the caller's own session (device public key
  /// info, api token info), or public (version, core info, the
  /// capability catalog).
  Other,
}

/// The gate of every read request, as an exhaustive match: a new
/// request fails to compile here until it is classified, and a
/// gated one must bring a request for [read_gate_suite] to send.
fn read_gate(method: ReadRequestMethod) -> ReadGate {
  use ReadGate::{Admin, ControlPlane, Other, Users};
  use ReadRequest as R;
  use ReadRequestMethod as M;

  // No id below exists: the gate must fire before the lookup
  // would 404 (a 404 would be an existence oracle).
  let checkpoint = || CheckpointId::from_u128(1);
  let device = || DeviceId::from_u128(1);
  let key = || EncryptionKeyId::from_u128(1);
  let onboarding_key = || OnboardingKeyId::from_u128(1);
  let secret = || SecretId::from_u128(1);
  let mapping = || SecretMappingId::from_u128(1);
  let secret_provider = || ProviderId::from_u128(1);
  let user = || UserId::from_u128(1).0.to_string();

  match method {
    // The capability catalog is as public as the version.
    M::GetVersion | M::GetCoreInfo | M::ListCapabilities => Other,
    M::GetUsername => {
      Users(R::GetUsername(GetUsername { user_id: user() }))
    }
    M::Search => Users(R::Search(Search {
      keyword: String::from("read-gate"),
    })),
    M::GetCounts => Users(R::GetCounts(GetCounts {})),
    M::GetHealth => Users(R::GetHealth(GetHealth {})),
    M::ListArchive => Users(R::ListArchive(ListArchive {})),
    // ==== GROUP ====
    M::ListGroups => ControlPlane(R::ListGroups(ListGroups {
      terms: Vec::new(),
      names: Vec::new(),
      limit: None,
      page: None,
    })),
    // ==== USER ====
    M::ListUsers => ControlPlane(R::ListUsers(ListUsers {
      terms: Vec::new(),
      groups: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::GetUser => ControlPlane(R::GetUser(GetUser { id: user() })),
    // ==== DEVICE ====
    M::ListDevices => ControlPlane(R::ListDevices(ListDevices {
      terms: Vec::new(),
      groups: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::GetDevice => {
      ControlPlane(R::GetDevice(GetDevice { id: device() }))
    }
    // Device clients only (a user gets 403): its own keys.
    M::GetDevicePublicKeyInfo => Other,
    // ==== ONBOARDING KEY ====
    M::ListOnboardingKeys => {
      ControlPlane(R::ListOnboardingKeys(ListOnboardingKeys {
        terms: Vec::new(),
        groups: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }))
    }
    M::GetOnboardingKey => {
      ControlPlane(R::GetOnboardingKey(GetOnboardingKey {
        id: onboarding_key(),
      }))
    }
    M::ListRecoveryKeys => {
      ControlPlane(R::ListRecoveryKeys(ListRecoveryKeys {
        device: device(),
      }))
    }
    // ==== POLICY ====
    M::ListPolicies => ControlPlane(R::ListPolicies(ListPolicies {
      terms: Vec::new(),
      groups: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::GetPolicy => ControlPlane(R::GetPolicy(GetPolicy {
      id: String::from("read-gate-policy"),
    })),
    // ==== ROLE ====
    M::ListRoles => ControlPlane(R::ListRoles(ListRoles {})),
    M::GetMyAccess => Other,
    M::GetEffectiveAccess => {
      ControlPlane(R::GetEffectiveAccess(GetEffectiveAccess {
        principal: AccessPrincipal::User(user()),
      }))
    }
    M::ExplainAccess => {
      ControlPlane(R::ExplainAccess(ExplainAccess {
        principal: AccessPrincipal::Device(device().0),
        capability: Capability::SecretRead,
        target: Some(AccessTarget::Environment(String::from(
          "read-gate-environment",
        ))),
      }))
    }
    M::GetRole => ControlPlane(R::GetRole(GetRole {
      id: cicada_client::entities::role::RoleId::from_u128(1),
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
    // ==== PROVIDER ====
    M::ListProviders => Users(R::ListProviders(ListProviders {
      kind: None,
      serves: None,
      terms: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::ListArchivedProviders => {
      ControlPlane(R::ListArchivedProviders(ListArchivedProviders {
        terms: Vec::new(),
        limit: None,
        page: None,
      }))
    }
    M::GetProvider => Users(R::GetProvider(GetProvider {
      id: secret_provider(),
    })),
    // ==== LOGIN PROVIDER / TRUSTED ISSUER ====
    M::ListLoginProviders => {
      Admin(R::ListLoginProviders(ListLoginProviders {}))
    }
    M::ListTrustedIssuers => {
      Admin(R::ListTrustedIssuers(ListTrustedIssuers {}))
    }
    // Ids and names only: an admin's.
    M::ListTrustedIssuerRules => ControlPlane(
      R::ListTrustedIssuerRules(ListTrustedIssuerRules {}),
    ),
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
    M::ListArchivedEncryptionKeys => ControlPlane(
      R::ListArchivedEncryptionKeys(ListArchivedEncryptionKeys {
        terms: Vec::new(),
        provider: None,
        limit: None,
        page: None,
      }),
    ),
    M::GetEncryptionKey => {
      Users(R::GetEncryptionKey(GetEncryptionKey { id: key() }))
    }
    M::GetEncryptionKeyUsage => {
      ControlPlane(R::GetEncryptionKeyUsage(GetEncryptionKeyUsage {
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
    M::ListLogs => ControlPlane(R::ListLogs(ListLogs {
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
    M::GetActivity => {
      ControlPlane(R::GetActivity(GetActivity::default()))
    }
  }
}

/// Every gated read, walked from [ReadRequestMethod] and classified
/// by [read_gate]: refused (403) for a device, for a user without
/// the capability on the control-plane reads — even when a policy
/// grants their group every filesystem and environment with write —
/// and for a manager on the root reads. The refusal comes before any
/// lookup (none of the ids exist, a 404 would be an existence
/// oracle). The lowest client each class lets through is not
/// refused, so the classification is the resolvers' real gate in
/// both directions.
pub(super) async fn read_gate_suite() {
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("read-gate-all-policy"),
    enabled: true,
    groups: Some(vec![String::from("read-gate-group")]),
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
      Capability::EncryptionKeyWrap,
    ]),
    environments: scope_all(),
    filesystems: scope_all(),
    encryption_keys: scope_all(),
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let user = user_client(
    "read-gate-user",
    false,
    vec![String::from("read-gate-group")],
  )
  .await;
  let manager = manager_client("read-gate-manager").await;
  let admin = admin_client("read-gate-admin").await;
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

  let (mut control_plane_gated, mut root_gated, mut users_gated) =
    (0, 0, 0);
  for method in ReadRequestMethod::iter() {
    match read_gate(method) {
      ReadGate::ControlPlane(request) => {
        control_plane_gated += 1;
        refuse(&request, "user", &user).await;
        refuse(&request, "device", &device).await;
        pass(&request, "manager", &manager).await;
      }
      ReadGate::Admin(request) => {
        root_gated += 1;
        refuse(&request, "user", &user).await;
        refuse(&request, "device", &device).await;
        refuse(&request, "manager", &manager).await;
        pass(&request, "admin", &admin).await;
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
  assert_eq!(control_plane_gated, 20);
  assert_eq!(root_gated, 2);
  assert_eq!(users_gated, 21);

  query::policy::delete_policy(policy.id).await.unwrap();
}

/// The api docs' "who may call what" table names every
/// control-plane read and every admin-only one in its row, and the
/// control-plane reads row names no read the resolvers let others
/// through.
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
  let control_plane = row("Control plane (reads)");
  let root = row("Admin only");
  let (mut missing, mut misplaced) = (Vec::new(), Vec::new());
  for method in ReadRequestMethod::iter() {
    let named = |row: &str| row.contains(&format!("`{method}`"));
    match read_gate(method) {
      ReadGate::ControlPlane(_) if !named(control_plane) => {
        missing.push(method)
      }
      ReadGate::Admin(_) if !named(root) => missing.push(method),
      ReadGate::ControlPlane(_) | ReadGate::Admin(_) => {}
      _ if named(control_plane) => misplaced.push(method),
      _ => {}
    }
  }
  assert!(
    missing.is_empty() && misplaced.is_empty(),
    "api.md 'Who may call what': gated reads missing from their row: {missing:?}; in the control-plane reads row but not gated there: {misplaced:?}"
  );
}

/// The declared [Requirement] of every gated read agrees with its
/// gate: a control-plane read needs a control-plane capability (or
/// any capability of a control-plane area), a root one is root's,
/// and a read open to every user needs a list, a read, or a
/// data-plane capability. The public reads need nothing.
#[test]
fn requirements_match_the_gates() {
  use crate::permission::Requirement;
  for method in ReadRequestMethod::iter() {
    match read_gate(method) {
      ReadGate::ControlPlane(request) => {
        match request.requirement() {
          Requirement::Capability(capability) => assert!(
            capability.is_control_plane(),
            "{method} needs {capability}"
          ),
          Requirement::Area(area) => {
            let capabilities = Capability::iter()
              .filter(|capability| capability.area() == area)
              .collect::<Vec<_>>();
            assert!(!capabilities.is_empty(), "{method}: no {area}");
            assert!(
              capabilities
                .iter()
                .all(|capability| capability.is_control_plane()),
              "{method} needs any {area} capability"
            )
          }
          other => {
            panic!(
              "{method} is control-plane gated, requires {other}"
            )
          }
        }
      }
      ReadGate::Admin(request) => {
        assert_eq!(
          request.requirement(),
          Requirement::Admin,
          "{method}"
        )
      }
      ReadGate::Users(request) => match request.requirement() {
        Requirement::Admin => panic!("{method} is open to users"),
        Requirement::Capability(capability) => assert!(
          ["list", "read"].contains(&capability.verb())
            || !capability.is_control_plane(),
          "{method} is open to users, needs {capability}"
        ),
        _ => {}
      },
      ReadGate::Other => {}
    }
  }
  assert_eq!(
    ReadRequest::ListCapabilities(ListCapabilities {}).requirement(),
    Requirement::Open
  );
}
