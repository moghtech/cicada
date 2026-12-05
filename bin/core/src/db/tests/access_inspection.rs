//! The inspection reads: GetEffectiveAccess (what a user or device
//! holds, and the grants it comes from) and ExplainAccess (one
//! capability on one target, and why).

use cicada_client::{
  api::read::{
    ExplainAccess, GetEffectiveAccess, GetEffectiveAccessResponse,
    GetPolicy, ListGroups, ListPolicies,
  },
  api::write::CreateDevice,
  entities::{
    access::{
      AccessDenial, AccessPrincipal, AccessSource, AccessSourceKind,
      AccessTarget,
    },
    capability::Capability,
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::{
  auth::middleware::Client, permission::implied_group_access,
};

/// The status of a refused request.
fn status<T>(result: mogh_error::Result<T>) -> Option<StatusCode> {
  result.err().map(|e| e.status)
}

/// The sources of `capability` in an effective access.
fn sources_of(
  access: &GetEffectiveAccessResponse,
  capability: Capability,
) -> Vec<AccessSource> {
  access
    .capabilities
    .iter()
    .find(|held| held.capability == capability)
    .map(|held| held.sources.clone())
    .unwrap_or_default()
}

/// A source as (kind, policy name, role name, names), for
/// comparisons.
type Shown = (
  AccessSourceKind,
  Option<String>,
  Option<String>,
  Vec<String>,
);

fn shown(sources: &[AccessSource]) -> Vec<Shown> {
  let mut shown = sources
    .iter()
    .map(|source| {
      (
        source.kind,
        source.policy_name.clone(),
        source.role_name.clone(),
        source.names.clone(),
      )
    })
    .collect::<Vec<_>>();
  shown.sort_by_key(|source| format!("{source:?}"));
  shown
}

fn role(policy: &str, role: &str, names: &[&str]) -> Shown {
  (
    AccessSourceKind::Role,
    Some(String::from(policy)),
    Some(String::from(role)),
    names.iter().map(|name| name.to_string()).collect(),
  )
}

fn own(policy: &str, names: &[&str]) -> Shown {
  (
    AccessSourceKind::Policy,
    Some(String::from(policy)),
    None,
    names.iter().map(|name| name.to_string()).collect(),
  )
}

fn implied(names: &[&str]) -> Shown {
  (
    AccessSourceKind::Implied,
    None,
    None,
    names.iter().map(|name| name.to_string()).collect(),
  )
}

/// GetEffectiveAccess lists each capability with the grants it
/// comes from (a policy's own capability, a role, implied access),
/// their scopes named; ExplainAccess decides one capability on one
/// target like the handlers do (devices, admins, the identity
/// scope, disabled principals). Both need `policy:read` and the
/// principal's read reaching it, and ExplainAccess the target in
/// sight.
pub(super) async fn access_inspection_suite() {
  ensure_base_policy().await;
  let implied_users = implied_group_access().users;
  let env = environment("ai-env").await;
  let ops_env = environment("ai-ops").await;
  let other_env = environment("ai-other").await;
  let fs = filesystem("ai-fs").await;
  let key = seeded_memory_key("ai-key", 151).await;
  let all = || Some(vec![String::from("*")]);

  let mut policies = Vec::new();
  let mut create = async |body: CreatePolicy| {
    let policy = query::policy::create_policy(body).await.unwrap();
    policies.push(policy.id.clone());
    policy
  };
  // The developers read the environment and the filesystem (the
  // `reader` role), and create secrets there and wrap under the key
  // (the policy's own capabilities). WrapKey reaches a user, never a
  // device.
  create(CreatePolicy {
    name: String::from("ai-readers"),
    enabled: true,
    groups: Some(vec![String::from("ai-devs")]),
    roles: Some(vec![String::from("reader")]),
    capabilities: Some(vec![
      Capability::SecretCreate,
      Capability::EncryptionKeyWrap,
    ]),
    environments: Some(vec![env.0.clone()]),
    filesystems: Some(vec![fs.id.0.clone()]),
    encryption_keys: Some(vec![key.id.0.clone()]),
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await;
  // The leads manage the developers.
  create(CreatePolicy {
    name: String::from("ai-user-managers"),
    enabled: true,
    groups: Some(vec![String::from("ai-leads")]),
    roles: Some(vec![String::from("user-manager")]),
    capabilities: None,
    environments: Default::default(),
    filesystems: Default::default(),
    encryption_keys: Default::default(),
    providers: Default::default(),
    managed_groups: Some(vec![String::from("ai-devs")]),
  })
  .await;
  // The inspecting callers: an auditor sees every principal and
  // resource; a limited one reads the policies, and the users of
  // the leads alone.
  create(CreatePolicy {
    name: String::from("ai-auditors"),
    enabled: true,
    groups: Some(vec![String::from("ai-auditors")]),
    roles: Some(vec![String::from("auditor")]),
    capabilities: None,
    environments: all(),
    filesystems: all(),
    encryption_keys: all(),
    providers: all(),
    managed_groups: all(),
  })
  .await;
  create(CreatePolicy {
    name: String::from("ai-limited"),
    enabled: true,
    groups: Some(vec![String::from("ai-limited")]),
    roles: None,
    capabilities: Some(vec![
      Capability::PolicyRead,
      Capability::UserRead,
    ]),
    environments: Default::default(),
    filesystems: Default::default(),
    encryption_keys: Default::default(),
    providers: Default::default(),
    managed_groups: Some(vec![String::from("ai-leads")]),
  })
  .await;

  create(CreatePolicy {
    name: String::from("ai-policy-only"),
    enabled: true,
    groups: Some(vec![String::from("ai-policy-only")]),
    roles: None,
    capabilities: Some(vec![Capability::PolicyRead]),
    environments: Default::default(),
    filesystems: Default::default(),
    encryption_keys: Default::default(),
    providers: Default::default(),
    managed_groups: Some(vec![String::from("ai-policy-only")]),
  })
  .await;

  let developer = user_client(
    "ai-developer",
    false,
    vec![String::from("ai-devs"), String::from("ai-ops")],
  )
  .await;
  let lead =
    user_client("ai-lead", false, vec![String::from("ai-leads")])
      .await;
  let disabled = query::user::create_user(CreateUser {
    username: String::from("ai-disabled"),
    password: None,
    avatar: None,
    enabled: false,
    groups: Some(vec![String::from("ai-devs")]),
    admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let admin = admin_client("ai-admin").await;
  let auditor = user_client(
    "ai-auditor",
    false,
    vec![String::from("ai-auditors")],
  )
  .await;
  let limited = user_client(
    "ai-limited",
    false,
    vec![String::from("ai-limited")],
  )
  .await;
  let plain = user_client("ai-plain", false, Vec::new()).await;
  let policy_only = user_client(
    "ai-policy-only",
    false,
    vec![String::from("ai-policy-only")],
  )
  .await;
  let device = query::device::create_device(CreateDevice {
    name: String::from("ai-device"),
    public_keys: vec![test_public_key("ai-device-pk")],
    enabled: true,
    groups: vec![String::from("ai-devs")],
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  })
  .await
  .unwrap();
  let id = |client: &Client| client.as_user().unwrap().id.0.clone();
  let user = |client: &Client| AccessPrincipal::User(id(client));

  let effective =
    async |caller: &Client, principal: AccessPrincipal| {
      GetEffectiveAccess { principal }
        .resolve(&read_args(caller.clone()))
        .await
    };
  let explain = async |caller: &Client,
                       principal: AccessPrincipal,
                       capability: Capability,
                       target: Option<AccessTarget>| {
    ExplainAccess {
      principal,
      capability,
      target,
    }
    .resolve(&read_args(caller.clone()))
    .await
  };
  // ==== GetEffectiveAccess ====

  let access = effective(&auditor, user(&developer)).await.unwrap();
  assert_eq!(access.name, "ai-developer");
  assert!(access.enabled && !access.admin);
  assert_eq!(access.groups, ["ai-devs", "ai-ops"]);
  assert_eq!(access.implied_access, implied_users);
  let read = access
    .capabilities
    .iter()
    .find(|held| held.capability == Capability::SecretRead)
    .unwrap();
  let mut read_names = vec!["ai-env"];
  if implied_users {
    read_names.push("ai-ops");
  }
  assert_eq!(read.names, read_names);
  assert_eq!(read.ids.len(), read_names.len());
  let mut expected = vec![role("ai-readers", "reader", &["ai-env"])];
  if implied_users {
    expected.push(implied(&["ai-ops"]));
  }
  expected.sort_by_key(|source| format!("{source:?}"));
  assert_eq!(
    shown(&sources_of(&access, Capability::SecretRead)),
    expected
  );
  assert_eq!(
    shown(&sources_of(&access, Capability::SecretCreate)),
    [own("ai-readers", &["ai-env"])]
  );
  // The environment's list comes from the `reader` role and from
  // implied access, never from the policy's own `secret:create`.
  let mut expected = vec![role("ai-readers", "reader", &["ai-env"])];
  if implied_users {
    expected.push(implied(&["ai-ops"]));
  }
  expected.sort_by_key(|source| format!("{source:?}"));
  assert_eq!(
    shown(&sources_of(&access, Capability::EnvironmentList)),
    expected
  );
  assert_eq!(
    shown(&sources_of(&access, Capability::EncryptionKeyWrap)),
    [own("ai-readers", &["ai-key"])]
  );
  // Every user's policy (the base policy) gives its role
  // everywhere.
  let search = sources_of(&access, Capability::SearchRead);
  assert!(
    search.iter().any(
      |source| source.kind == AccessSourceKind::Role && source.all
    ),
    "{search:?}"
  );
  // Nothing of the leads' policy.
  assert!(sources_of(&access, Capability::UserUpdate).is_empty());

  // A device holds the secrets and files alone: no WrapKey, though
  // its group's policy grants it.
  let held =
    effective(&auditor, AccessPrincipal::Device(device.id.0.clone()))
      .await
      .unwrap();
  assert_eq!(held.name, "ai-device");
  assert!(!held.admin);
  for capability in &held.capabilities {
    assert!(
      capability.capability.applies_to_devices()
        || [Capability::EnvironmentList, Capability::FilesystemList]
          .contains(&capability.capability),
      "{:?}",
      capability.capability
    );
  }
  assert!(
    !sources_of(&held, Capability::FileRead).is_empty(),
    "{held:?}"
  );
  assert!(
    sources_of(&held, Capability::EncryptionKeyWrap).is_empty()
  );

  // An admin holds everything, and is an admin's to inspect.
  let admin_response = effective(&admin, user(&admin)).await.unwrap();
  assert!(
    admin_response.admin && admin_response.capabilities.is_empty()
  );
  assert_eq!(
    status(effective(&auditor, user(&admin)).await),
    Some(StatusCode::FORBIDDEN)
  );
  // A disabled user, with what its grants give once enabled.
  let off =
    effective(&auditor, AccessPrincipal::User(disabled.id.0.clone()))
      .await
      .unwrap();
  assert!(!off.enabled);
  assert!(!sources_of(&off, Capability::SecretRead).is_empty());

  // The gates: `policy:read`, then the principal's read reaching
  // it (the caller's own user aside).
  assert_eq!(
    status(effective(&plain, user(&developer)).await),
    Some(StatusCode::FORBIDDEN)
  );
  assert_eq!(
    status(effective(&limited, user(&developer)).await),
    Some(StatusCode::FORBIDDEN)
  );
  effective(&limited, user(&lead)).await.unwrap();
  effective(&limited, user(&limited)).await.unwrap();
  assert_eq!(
    status(
      effective(
        &limited,
        AccessPrincipal::Device(device.id.0.clone())
      )
      .await
    ),
    Some(StatusCode::FORBIDDEN)
  );
  assert_eq!(
    status(
      effective(
        &auditor,
        AccessPrincipal::User(String::from("ai-nobody"))
      )
      .await
    ),
    Some(StatusCode::NOT_FOUND)
  );
  // To a caller of limited scope, a username naming nobody is the
  // same 403 as a user outside its managed groups (a principal, and
  // an identity capability's target), and a policy name naming
  // nothing the same 403 as a policy out of reach: no name probe.
  fn refusal<T>(
    result: mogh_error::Result<T>,
  ) -> (StatusCode, String) {
    let e = result.map(|_| ()).unwrap_err();
    (e.status, format!("{:#}", e.error))
  }
  let outside = (
    StatusCode::FORBIDDEN,
    String::from("Permission denied: outside your managed groups"),
  );
  for reference in ["ai-developer", "ai-nobody"] {
    assert_eq!(
      refusal(
        effective(&limited, AccessPrincipal::User(reference.into()))
          .await
      ),
      outside,
      "{reference}"
    );
    assert_eq!(
      refusal(
        explain(
          &limited,
          user(&limited),
          Capability::UserRead,
          Some(AccessTarget::User(reference.into())),
        )
        .await
      ),
      outside,
      "{reference}"
    );
  }
  for reference in ["ai-readers", "ai-no-such-policy"] {
    assert_eq!(
      refusal(
        explain(
          &limited,
          user(&limited),
          Capability::PolicyRead,
          Some(AccessTarget::Policy(reference.into())),
        )
        .await
      ),
      outside,
      "{reference}"
    );
  }
  // A `*` holder sees every name anyway: the real 404.
  assert_eq!(
    status(
      explain(
        &auditor,
        user(&auditor),
        Capability::PolicyRead,
        Some(AccessTarget::Policy(String::from("ai-no-such-policy"))),
      )
      .await
    ),
    Some(StatusCode::NOT_FOUND)
  );

  // `policy:read` is scoped like the policy writes: the limited
  // caller, managing `ai-leads`, lists and reads the leads' policy
  // alone, and lists the groups it manages. One managing its own
  // group alone lists its own policy alone.
  let policy_names = async |caller: &Client| {
    ListPolicies {
      terms: vec![String::from("ai-")],
      groups: Vec::new(),
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }
    .resolve(&read_args(caller.clone()))
    .await
    .map(|policies| {
      let mut names = policies
        .into_iter()
        .map(|policy| policy.name)
        .collect::<Vec<_>>();
      names.sort();
      names
    })
  };
  assert_eq!(
    policy_names(&limited).await.unwrap(),
    ["ai-user-managers"]
  );
  let seen_by_auditor = policy_names(&auditor).await.unwrap();
  for name in ["ai-readers", "ai-user-managers", "ai-limited"] {
    assert!(
      seen_by_auditor.iter().any(|seen| seen == name),
      "{name}"
    );
  }
  assert_eq!(
    policy_names(&policy_only).await.unwrap(),
    ["ai-policy-only"]
  );
  assert_eq!(
    status(policy_names(&plain).await),
    Some(StatusCode::FORBIDDEN)
  );
  let get_policy = async |caller: &Client, name: &str| {
    GetPolicy {
      id: String::from(name),
    }
    .resolve(&read_args(caller.clone()))
    .await
  };
  get_policy(&limited, "ai-user-managers").await.unwrap();
  assert_eq!(
    status(get_policy(&limited, "ai-readers").await),
    Some(StatusCode::FORBIDDEN)
  );
  assert_eq!(
    status(get_policy(&policy_only, "ai-readers").await),
    Some(StatusCode::FORBIDDEN)
  );
  // To a reader of limited scope, a missing policy and an existing
  // one out of reach (of named groups, for everyone, of no group)
  // answer the same body, which names none of their groups.
  let everyone = create(CreatePolicy {
    name: String::from("ai-everyone"),
    enabled: true,
    groups: all(),
    roles: None,
    capabilities: None,
    environments: Default::default(),
    filesystems: Default::default(),
    encryption_keys: Default::default(),
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await;
  let groupless = create(CreatePolicy {
    name: String::from("ai-groupless"),
    enabled: true,
    groups: None,
    roles: None,
    capabilities: None,
    environments: Default::default(),
    filesystems: Default::default(),
    encryption_keys: Default::default(),
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await;
  let body = async |name: &str| {
    let e = get_policy(&limited, name).await.unwrap_err();
    (e.status, format!("{:#}", e.error))
  };
  let missing = body("ai-no-such-policy").await;
  assert_eq!(
    missing,
    (
      StatusCode::FORBIDDEN,
      String::from("Permission denied: outside your managed groups")
    )
  );
  for name in [
    "ai-readers",
    "ai-auditors",
    everyone.name.as_str(),
    groupless.id.0.as_str(),
  ] {
    assert_eq!(body(name).await, missing, "{name}");
  }
  let managed = ListGroups {
    terms: Vec::new(),
    names: Vec::new(),
    limit: Some(0),
    page: None,
  }
  .resolve(&read_args(limited.clone()))
  .await
  .unwrap();
  assert_eq!(
    managed
      .into_iter()
      .map(|group| group.name)
      .collect::<Vec<_>>(),
    ["ai-leads"]
  );

  // Without `user:read` / `device:read`, a caller can't tell which
  // principals exist: 403 whether or not one does. Its own user
  // needs nothing, as the principal and as a target.
  for reference in ["ai-developer", "ai-nobody"] {
    assert_eq!(
      status(
        effective(
          &policy_only,
          AccessPrincipal::User(reference.into())
        )
        .await
      ),
      Some(StatusCode::FORBIDDEN),
      "{reference}"
    );
  }
  assert_eq!(
    status(
      effective(
        &policy_only,
        AccessPrincipal::Device(
          cicada_client::entities::device::DeviceId::from_u128(9).0
        )
      )
      .await
    ),
    Some(StatusCode::FORBIDDEN)
  );
  effective(
    &policy_only,
    AccessPrincipal::User("ai-policy-only".into()),
  )
  .await
  .unwrap();

  // ==== ExplainAccess ====

  let on = |reference: &str| {
    Some(AccessTarget::Environment(String::from(reference)))
  };
  // Through the role, with the implied grant elsewhere.
  let answer = explain(
    &auditor,
    user(&developer),
    Capability::SecretRead,
    on("ai-env"),
  )
  .await
  .unwrap();
  assert!(answer.allowed && answer.denial.is_none());
  assert_eq!(
    shown(&answer.matched),
    [role("ai-readers", "reader", &["ai-env"])]
  );
  if implied_users {
    assert_eq!(shown(&answer.elsewhere), [implied(&["ai-ops"])]);
    // Through implied access.
    let answer = explain(
      &auditor,
      user(&developer),
      Capability::SecretRead,
      on("ai-ops"),
    )
    .await
    .unwrap();
    assert!(answer.allowed);
    assert_eq!(shown(&answer.matched), [implied(&["ai-ops"])]);
  }
  // Held elsewhere only.
  let answer = explain(
    &auditor,
    user(&developer),
    Capability::SecretRead,
    Some(AccessTarget::Environment(other_env.0.clone())),
  )
  .await
  .unwrap();
  assert!(!answer.allowed);
  assert_eq!(answer.denial, Some(AccessDenial::NotGranted));
  assert!(answer.matched.is_empty());
  assert!(!answer.elsewhere.is_empty());

  // A global capability, from every user's policy.
  let answer =
    explain(&auditor, user(&developer), Capability::SearchRead, None)
      .await
      .unwrap();
  assert!(answer.allowed, "{answer:?}");
  assert!(!answer.matched.is_empty());

  // The identity scope: the developer is in a group the leads do
  // not manage; the disabled user is not.
  let answer = explain(
    &auditor,
    user(&lead),
    Capability::UserUpdate,
    Some(AccessTarget::User(id(&developer))),
  )
  .await
  .unwrap();
  assert!(!answer.allowed);
  assert_eq!(answer.denial, Some(AccessDenial::NotGranted));
  assert_eq!(answer.outside_groups, ["ai-ops"]);
  assert_eq!(
    shown(&answer.matched),
    [role("ai-user-managers", "user-manager", &["ai-devs"])]
  );
  let answer = explain(
    &auditor,
    user(&lead),
    Capability::UserUpdate,
    Some(AccessTarget::User(String::from("ai-disabled"))),
  )
  .await
  .unwrap();
  assert!(answer.allowed && answer.outside_groups.is_empty());
  // An admin is never reached (an admin's question).
  let answer = explain(
    &admin,
    user(&lead),
    Capability::UserUpdate,
    Some(AccessTarget::User(id(&admin))),
  )
  .await
  .unwrap();
  assert!(!answer.allowed);
  assert_eq!(answer.denial, Some(AccessDenial::AdminTarget));
  // An admin holds everything.
  let answer = explain(
    &admin,
    user(&admin),
    Capability::UserUpdate,
    Some(AccessTarget::User(id(&lead))),
  )
  .await
  .unwrap();
  assert!(answer.allowed && answer.admin);

  // A device: nothing beyond the secrets and files, nor WrapKey,
  // nor an environment's list.
  let device_principal =
    || AccessPrincipal::Device(device.id.0.clone());
  for (capability, target) in [
    (Capability::RoleRead, None),
    (
      Capability::EncryptionKeyWrap,
      Some(AccessTarget::EncryptionKey(key.id.0.clone())),
    ),
    (Capability::EnvironmentList, on("ai-env")),
  ] {
    let answer =
      explain(&auditor, device_principal(), capability, target)
        .await
        .unwrap();
    assert!(!answer.allowed, "{capability}");
    assert_eq!(
      answer.denial,
      Some(AccessDenial::DeviceCapability),
      "{capability}"
    );
  }

  // A disabled user: the grants give it, Core refuses it.
  let answer = explain(
    &auditor,
    AccessPrincipal::User(String::from("ai-disabled")),
    Capability::SecretRead,
    on("ai-env"),
  )
  .await
  .unwrap();
  assert!(!answer.allowed && !answer.enabled);
  assert_eq!(answer.denial, Some(AccessDenial::Disabled));
  assert!(!answer.matched.is_empty());

  // A workload user: the grants give it, every write minting a
  // credential refuses it, as ExplainAccess says; what mints none
  // stays allowed.
  create(CreatePolicy {
    name: String::from("ai-ci-deployers"),
    enabled: true,
    groups: Some(vec![String::from("ai-ci")]),
    roles: None,
    capabilities: Some(vec![
      Capability::DeviceCreate,
      Capability::DeviceCredential,
      Capability::DeviceUpdate,
      Capability::OnboardingKeyCreate,
    ]),
    environments: Default::default(),
    filesystems: Default::default(),
    encryption_keys: Default::default(),
    providers: Default::default(),
    managed_groups: Some(vec![String::from("ai-devs")]),
  })
  .await;
  let (ci, _) = orphan_workload_user(
    "aiInspectIssuer1",
    "aiInspectRule001",
    "ai-ci rule",
    &["ai-ci"],
    "repo:org/app",
  )
  .await;
  let ci_principal = || AccessPrincipal::User(ci.id.0.clone());
  for (capability, target, allowed) in [
    // A device created without a key is no credential: the create
    // stays open to it.
    (
      Capability::DeviceCreate,
      Some(AccessTarget::Device(device.id.0.clone())),
      true,
    ),
    (
      Capability::DeviceCredential,
      Some(AccessTarget::Device(device.id.0.clone())),
      false,
    ),
    (
      Capability::OnboardingKeyCreate,
      Some(AccessTarget::Device(device.id.0.clone())),
      false,
    ),
    (
      Capability::DeviceUpdate,
      Some(AccessTarget::Device(device.id.0.clone())),
      true,
    ),
  ] {
    let answer =
      explain(&auditor, ci_principal(), capability, target)
        .await
        .unwrap();
    assert_eq!(answer.allowed, allowed, "{capability}");
    assert!(!answer.matched.is_empty(), "{capability}");
    assert_eq!(
      answer.denial,
      (!allowed).then_some(AccessDenial::WorkloadCredential),
      "{capability}"
    );
  }
  // The real gate agrees: of the create, the public keys alone are
  // refused it.
  let workload_client = Client::User(
    query::user::get_user_entity(ci.id.0.clone()).await.unwrap(),
  );
  let ci_device = |public_keys: Vec<String>| CreateDevice {
    name: String::from("ai-ci-device"),
    public_keys,
    enabled: true,
    groups: vec![String::from("ai-devs")],
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  };
  let err = ci_device(vec![test_public_key("ai-ci-device")])
    .resolve(&write_args(workload_client.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  assert!(
    format!("{:#}", err.error).contains("Workload users"),
    "{:#}",
    err.error
  );
  // Without a key the create is past that gate (the workload
  // credentials suite creates one). What stops this workload is the
  // subset rule: its device would take the grants of a group it
  // does not hold.
  let err = ci_device(Vec::new())
    .resolve(&write_args(workload_client))
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  assert!(
    !format!("{:#}", err.error).contains("Workload users"),
    "{:#}",
    err.error
  );
  sqlx::query("DELETE FROM users WHERE workload_issuer = $1")
    .bind("aiInspectIssuer1")
    .execute(crate::db::pool())
    .await
    .unwrap();

  // A target of the capability's scope kind, or none for a global
  // one (400).
  for (capability, target) in [
    (Capability::SecretRead, None),
    (Capability::SearchRead, on("ai-env")),
    (
      Capability::SecretRead,
      Some(AccessTarget::Filesystem(fs.id.0.clone())),
    ),
    (Capability::UserUpdate, on("ai-env")),
  ] {
    assert_eq!(
      status(
        explain(&auditor, user(&developer), capability, target).await
      ),
      Some(StatusCode::BAD_REQUEST),
      "{capability}"
    );
  }
  let answer = explain(
    &policy_only,
    user(&policy_only),
    Capability::UserUpdate,
    Some(AccessTarget::User(String::from("ai-policy-only"))),
  )
  .await
  .unwrap();
  assert_eq!(answer.denial, Some(AccessDenial::NotGranted));
  assert_eq!(
    status(
      explain(
        &policy_only,
        user(&policy_only),
        Capability::UserUpdate,
        Some(AccessTarget::User(String::from("ai-developer"))),
      )
      .await
    ),
    Some(StatusCode::FORBIDDEN)
  );
  // The target in sight: the limited caller lists no environment.
  assert_eq!(
    status(
      explain(
        &limited,
        user(&lead),
        Capability::SecretRead,
        on("ai-env")
      )
      .await
    ),
    Some(StatusCode::FORBIDDEN)
  );

  // ==== cleanup ====

  query::device::delete_device(device.id.0.clone())
    .await
    .unwrap();
  // The admin stays: the last one can't be removed.
  for client in
    [&developer, &lead, &auditor, &limited, &plain, &policy_only]
  {
    query::user::delete_user(client.as_user().unwrap().id.clone())
      .await
      .unwrap();
  }
  query::user::delete_user(disabled.id.clone()).await.unwrap();
  for policy in policies {
    query::policy::delete_policy(policy).await.unwrap();
  }
  for environment in [&env, &ops_env, &other_env] {
    purge_env(environment).await;
  }
  purge_fs(&fs.id).await;
  purge_key(&key.id).await;
}
