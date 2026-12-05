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
  /// `client.require(capability)` first thing, for a capability a
  /// device never holds: a user whose policies grant the secret and
  /// file capabilities alone and every other client kind get 403
  /// before any lookup, a manager passes. Carries a request whose
  /// ids do not exist.
  Gated(ReadRequest),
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
  use ReadGate::{Admin, Gated, Other, Users};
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
    // Another user's name takes `user:list` before the lookup (the
    // caller's own needs nothing: username_suite).
    M::GetUsername => {
      Gated(R::GetUsername(GetUsername { user_id: user() }))
    }
    M::Search => Users(R::Search(Search {
      keyword: String::from("read-gate"),
    })),
    M::GetCounts => Users(R::GetCounts(GetCounts {})),
    M::GetHealth => Users(R::GetHealth(GetHealth {})),
    M::ListArchive => Users(R::ListArchive(ListArchive {})),
    // ==== GROUP ====
    M::ListGroups => Gated(R::ListGroups(ListGroups {
      terms: Vec::new(),
      names: Vec::new(),
      limit: None,
      page: None,
    })),
    // ==== USER ====
    M::ListUsers => Gated(R::ListUsers(ListUsers {
      terms: Vec::new(),
      groups: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::GetUser => Gated(R::GetUser(GetUser { id: user() })),
    M::ListGroupMembers => {
      Gated(R::ListGroupMembers(ListGroupMembers {
        group: String::from("ops"),
      }))
    }
    // ==== DEVICE ====
    M::ListDevices => Gated(R::ListDevices(ListDevices {
      terms: Vec::new(),
      groups: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::GetDevice => Gated(R::GetDevice(GetDevice { id: device() })),
    // Device clients only (a user gets 403): its own keys.
    M::GetDevicePublicKeyInfo => Other,
    // ==== ONBOARDING KEY ====
    M::ListOnboardingKeys => {
      Gated(R::ListOnboardingKeys(ListOnboardingKeys {
        terms: Vec::new(),
        groups: Vec::new(),
        limit: None,
        page: None,
        sort_by: Default::default(),
        sort_desc: None,
      }))
    }
    M::GetOnboardingKey => {
      Gated(R::GetOnboardingKey(GetOnboardingKey {
        id: onboarding_key(),
      }))
    }
    M::ListRecoveryKeys => {
      Gated(R::ListRecoveryKeys(ListRecoveryKeys {
        device: device(),
      }))
    }
    M::ListHookRuns => Gated(R::ListHookRuns(ListHookRuns {
      device: device(),
      failed: None,
      terms: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    // ==== POLICY ====
    M::ListPolicies => Gated(R::ListPolicies(ListPolicies {
      terms: Vec::new(),
      groups: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    })),
    M::GetPolicy => Gated(R::GetPolicy(GetPolicy {
      id: String::from("read-gate-policy"),
    })),
    // ==== ROLE ====
    M::ListRoles => Gated(R::ListRoles(ListRoles {})),
    M::GetMyAccess => Other,
    M::GetEffectiveAccess => {
      Gated(R::GetEffectiveAccess(GetEffectiveAccess {
        principal: AccessPrincipal::User(user()),
      }))
    }
    M::ExplainAccess => Gated(R::ExplainAccess(ExplainAccess {
      principal: AccessPrincipal::Device(device().0),
      capability: Capability::SecretRead,
      target: Some(AccessTarget::Environment(String::from(
        "read-gate-environment",
      ))),
    })),
    M::GetRole => Gated(R::GetRole(GetRole {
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
    | M::FindNodeMetadataWithPath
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
      // The stored secrets alone: a listing of every environment
      // would read the other suites' secret mappings too.
      local_only: true,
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
      Gated(R::ListArchivedProviders(ListArchivedProviders {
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
    M::ListTrustedIssuerRules => {
      Gated(R::ListTrustedIssuerRules(ListTrustedIssuerRules {}))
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
    M::ListArchivedEncryptionKeys => Gated(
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
      Gated(R::GetEncryptionKeyUsage(GetEncryptionKeyUsage {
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
    M::ListLogs => Gated(R::ListLogs(ListLogs {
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
    M::GetActivity => Gated(R::GetActivity(GetActivity::default())),
  }
}

/// Every gated read, walked from [ReadRequestMethod] and classified
/// by [read_gate]: refused (403) for a device, for a user without
/// the capability on the gated reads — even when a policy grants
/// their group every filesystem and environment with write —
/// and for a manager on the root reads. The refusal comes before any
/// lookup (none of the ids exist, a 404 would be an existence
/// oracle). The lowest client each class lets through is not
/// refused, so the classification is the resolvers' real gate in
/// both directions.
pub(super) async fn read_gate_suite() {
  ensure_base_policy().await;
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
  let user = listing_user_client(
    "read-gate-user",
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

  let (mut capability_gated, mut root_gated, mut users_gated) =
    (0, 0, 0);
  for method in ReadRequestMethod::iter() {
    match read_gate(method) {
      ReadGate::Gated(request) => {
        capability_gated += 1;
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
  assert_eq!(capability_gated, 23);
  assert_eq!(root_gated, 2);
  assert_eq!(users_gated, 20);

  // ==== the base role's reads, for a user without it ====
  // Search, GetCounts, GetHealth and ListArchive refuse what is no
  // user, then require the base role's capability, which every
  // suite user holds through the base policy. With it disabled the
  // suite user (its policy grants secret and file capabilities) is
  // refused each, and passes each once a policy grants it that one
  // capability. Run as a task: the base policy is enabled again
  // whatever the checks found.
  let set_base = async |enabled: bool| {
    sqlx::query("UPDATE policies SET enabled = $1 WHERE name = $2")
      .bind(enabled)
      .bind(crate::base_policy::BASE_POLICY_NAME)
      .execute(crate::db::pool())
      .await
      .unwrap()
      .rows_affected()
  };
  assert_eq!(set_base(false).await, 1, "the base policy");
  let checks = tokio::spawn({
    let user = user.clone();
    async move {
      let status = async |request: &ReadRequest| {
        request
          .clone()
          .resolve(&read_args(user.clone()))
          .await
          .err()
          .map(|e| e.status)
      };
      for (request, capability) in [
        (
          ReadRequest::Search(Search {
            keyword: String::from("read-gate"),
          }),
          Capability::SearchRead,
        ),
        (ReadRequest::GetCounts(GetCounts {}), Capability::CountRead),
        (
          ReadRequest::GetHealth(GetHealth {}),
          Capability::HealthRead,
        ),
        (
          ReadRequest::ListArchive(ListArchive {}),
          Capability::ArchiveList,
        ),
      ] {
        let method = ReadRequestMethod::from(&request);
        assert_eq!(
          status(&request).await,
          Some(StatusCode::FORBIDDEN),
          "{method} must refuse a user without {capability}"
        );
        let grant = query::policy::create_policy(CreatePolicy {
          name: format!("read-gate-base-{method}"),
          enabled: true,
          groups: Some(vec![String::from("read-gate-group")]),
          roles: None,
          capabilities: Some(vec![capability]),
          environments: None,
          filesystems: None,
          encryption_keys: None,
          providers: None,
          managed_groups: None,
        })
        .await
        .unwrap();
        let passed = status(&request).await;
        query::policy::delete_policy(grant.id).await.unwrap();
        assert_ne!(
          passed,
          Some(StatusCode::FORBIDDEN),
          "{method} must let a user holding {capability} through"
        );
      }
    }
  })
  .await;
  set_base(true).await;
  if let Err(e) = checks {
    std::panic::resume_unwind(e.into_panic());
  }

  query::policy::delete_policy(policy.id).await.unwrap();
}

/// The declared [Requirement] of every gated read agrees with its
/// gate: a gated read needs a capability a device never holds (or
/// any capability of such an area), a root one is root's, and a
/// read open to every user needs a list, a read, or a capability
/// devices hold. The public reads need nothing.
#[test]
fn requirements_match_the_gates() {
  use crate::permission::Requirement;
  for method in ReadRequestMethod::iter() {
    match read_gate(method) {
      ReadGate::Gated(request) => match request.requirement() {
        // The gated request names another user's id: the
        // capability applies (GetUsername).
        Requirement::Capability(capability)
        | Requirement::OwnOr(capability) => assert!(
          !capability.applies_to_devices(),
          "{method} needs {capability}"
        ),
        // Any managed-group capability: all of them are users'.
        Requirement::ManagedGroups => {}
        other => {
          panic!("{method} is capability gated, requires {other}")
        }
      },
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
          ["list", "read", "wrap"].contains(&capability.verb())
            || capability.applies_to_devices(),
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

/// FindNodeMetadata (and FindNodeMetadataWithPath, the same read
/// by path) with `interpolated` sizes a file by its
/// interpolated contents: a content read, `file:read` on the file
/// (403 for a client listing it only, whose answer would otherwise
/// carry the size the secrets give it, or through an interpolation
/// error the placeholder names and `:?` messages of a file it may
/// not read). The plain size stays a `file:list` read, and a folder
/// (no contents) is listed either way.
pub(super) async fn interpolated_metadata_gate_suite() {
  use cicada_client::{
    api::write::{CreateNode, CreateSecret},
    entities::{InterpolationMode, node::NodeKind},
  };

  let admin = admin_client("imd-admin").await;
  let key = seeded_memory_key("imd-key", 221).await;
  let fs = keyed_filesystem("imd-fs", &key.id).await;
  let env =
    query::environment::create_environment(CreateEnvironment {
      checkpoint_retention: None,
      parent: None,
      name: String::from("imd-env"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap()
    .id;
  CreateSecret {
    checkpoint_retention: None,
    name: String::from("PORT"),
    environment: env.clone(),
    description: String::new(),
    data: Some(String::from("5432")),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  let create = |name: &str, kind: NodeKind, data: Option<&str>| {
    let request = CreateNode {
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from(name),
      kind,
      interpolation: Some(InterpolationMode::Brackets),
      data: data.map(String::from),
      ..Default::default()
    };
    let args = write_args(admin.clone());
    async move { request.resolve(&args).await.unwrap() }
  };
  create("ok.env", NodeKind::File, Some("port=[[PORT]]")).await;
  create(
    "missing.env",
    NodeKind::File,
    Some("pw=[[DB_PASSWORD:?the imd password]]"),
  )
  .await;
  create("imd-folder", NodeKind::Folder, None).await;
  let policy = |name: &str, capabilities: Vec<Capability>| {
    query::policy::create_policy(CreatePolicy {
      name: String::from(name),
      enabled: true,
      groups: Some(vec![String::from(name)]),
      roles: None,
      capabilities: Some(capabilities),
      environments: scope(Some(vec![env.clone()])),
      filesystems: scope(Some(vec![fs.id.clone()])),
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
  };
  let listers = policy(
    "imd-listers",
    vec![Capability::FileList, Capability::SecretRead],
  )
  .await
  .unwrap();
  let readers = policy(
    "imd-readers",
    vec![
      Capability::FileList,
      Capability::FileRead,
      Capability::SecretRead,
    ],
  )
  .await
  .unwrap();
  let lister = user_client(
    "imd-lister",
    false,
    vec![String::from("imd-listers")],
  )
  .await;
  let reader = user_client(
    "imd-reader",
    false,
    vec![String::from("imd-readers")],
  )
  .await;
  // The read in both its forms: by parent and name, and by path
  // (the files are at the root, so the name is the path).
  let metadata = |client: &Client,
                  name: &str,
                  interpolated: bool,
                  by_path: bool| {
    let filesystem = fs.id.clone();
    let name = String::from(name);
    let environments = if interpolated {
      vec![String::from("imd-env")]
    } else {
      Vec::new()
    };
    let args = read_args(client.clone());
    async move {
      if by_path {
        FindNodeMetadataWithPath {
          filesystem,
          path: name.into(),
          interpolated,
          environments,
        }
        .resolve(&args)
        .await
      } else {
        FindNodeMetadata {
          filesystem,
          inode: None,
          parent: Some(1),
          name: Some(name),
          interpolated,
          environments,
        }
        .resolve(&args)
        .await
      }
    }
  };

  for by_path in [false, true] {
    // The plain size: a listing.
    assert_eq!(
      metadata(&lister, "ok.env", false, by_path)
        .await
        .unwrap()
        .size,
      "port=[[PORT]]".len() as u64,
      "by path: {by_path}"
    );
    // Interpolated: the reader gets the size the secret gives it,
    // the lister a 403 telling nothing of the file.
    assert_eq!(
      metadata(&reader, "ok.env", true, by_path)
        .await
        .unwrap()
        .size,
      "port=5432".len() as u64,
      "by path: {by_path}"
    );
    for name in ["ok.env", "missing.env"] {
      let err =
        metadata(&lister, name, true, by_path).await.unwrap_err();
      assert_eq!(
        err.status,
        StatusCode::FORBIDDEN,
        "{name}, by path: {by_path}"
      );
      let message = format!("{:#}", err.error);
      assert!(
        !message.contains("DB_PASSWORD")
          && !message.contains("imd password"),
        "{name}, by path: {by_path}: {message}"
      );
    }
    // The reader's failed interpolation is its own to see (400: the
    // file does not resolve with the environments named).
    let err = metadata(&reader, "missing.env", true, by_path)
      .await
      .unwrap_err();
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "by path: {by_path}"
    );
    assert!(format!("{:#}", err.error).contains("DB_PASSWORD"));
    // A folder holds no contents: listed, interpolated or not.
    for interpolated in [false, true] {
      let folder =
        metadata(&lister, "imd-folder", interpolated, by_path)
          .await
          .unwrap();
      assert_eq!(folder.kind, NodeKind::Folder);
    }
  }

  for policy in [listers.id, readers.id] {
    query::policy::delete_policy(policy).await.unwrap();
  }
  purge_fs(&fs.id).await;
  purge_env(&env).await;
  purge_key(&key.id).await;
}
