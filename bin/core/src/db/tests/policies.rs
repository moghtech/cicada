use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;

pub(super) async fn policies_suite(
  filesystem: &cicada_client::entities::filesystem::FilesystemRecord,
) {
  let base_env = environment("base").await;
  let prod_env = environment("prod").await;
  // `writer` on the environment alone: its file capabilities reach
  // nothing, and the explicit purge adds to it.
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("dev-access"),
    enabled: true,
    groups: Some(vec![String::from("devs")]),
    roles: Some(vec![String::from("writer")]),
    capabilities: Some(vec![Capability::SecretPurge]),
    environments: scope(Some(vec![base_env.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  assert_eq!(policy.groups.len(), 1);
  assert_eq!(policy.roles, ["writer"]);
  assert_eq!(policy.role_names, ["writer"]);
  assert_eq!(policy.capabilities, [Capability::SecretPurge]);
  assert_eq!(
    policy.effective_capabilities,
    [
      Capability::SecretRead,
      Capability::SecretCreate,
      Capability::SecretUpdate,
      Capability::SecretRename,
      Capability::SecretMove,
      Capability::SecretDelete,
      Capability::SecretRestore,
      Capability::SecretPurge,
    ]
  );
  assert_eq!(policy.environments, std::slice::from_ref(&base_env.0));
  // The grant lists come back with their names resolved, from
  // create as well as from reads.
  assert_eq!(policy.environment_names, ["base"]);
  assert!(policy.filesystems.is_empty());

  let fetched = query::policy::get_policy(String::from("dev-access"))
    .await
    .unwrap();
  assert_eq!(fetched.effective_capabilities.len(), 8);

  // A None list leaves its scope or field untouched; the
  // filesystems given bring the role's file capabilities to life.
  let updated = query::policy::update_policy(UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: scope(Some(vec![
      base_env.clone(),
      prod_env.clone(),
    ])),
    filesystems: scope(Some(vec![filesystem.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  assert_eq!(updated.roles, ["writer"]);
  assert_eq!(updated.capabilities, [Capability::SecretPurge]);
  assert!(
    updated
      .effective_capabilities
      .contains(&Capability::FileMove)
  );
  // Names stay index aligned with the ids, ordered by name.
  assert_eq!(updated.environment_names, ["base", "prod"]);
  assert_eq!(
    updated.environments,
    [base_env.0.clone(), prod_env.0.clone()]
  );
  assert_eq!(
    updated.filesystem_names,
    std::slice::from_ref(&filesystem.name)
  );

  // `"*"` stands for every resource of its kind, names included.
  let all = query::policy::update_policy(UpdatePolicy {
    environments: scope_all(),
    ..update(&policy.id)
  })
  .await
  .unwrap();
  assert_eq!(all.environments, ["*"]);
  assert_eq!(all.environment_names, ["*"]);
  // ...and alone: next to ids it is a 400.
  let err = query::policy::update_policy(UpdatePolicy {
    environments: Some(vec![String::from("*"), base_env.0.clone()]),
    ..update(&policy.id)
  })
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  // An id of no row, or no id at all, is a 400.
  for environments in [
    vec![EnvironmentId::from_u128(1).0],
    vec![String::from("not-an-id")],
  ] {
    let err = query::policy::update_policy(UpdatePolicy {
      environments: Some(environments),
      ..update(&policy.id)
    })
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST);
  }
  // An explicit capability without its scope is a 400, an update
  // emptying the scope it needs included; nothing of the refused
  // writes landed.
  let err = query::policy::update_policy(UpdatePolicy {
    environments: Some(Vec::new()),
    ..update(&policy.id)
  })
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let err = query::policy::update_policy(UpdatePolicy {
    capabilities: Some(vec![Capability::EncryptionKeyWrap]),
    ..update(&policy.id)
  })
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let current = query::policy::get_policy(policy.id.0.clone())
    .await
    .unwrap();
  assert_eq!(current.environments, ["*"]);
  assert_eq!(current.capabilities, [Capability::SecretPurge]);
  // A role's capability without a scope is inert, not refused.
  let keyless = query::policy::update_policy(UpdatePolicy {
    roles: Some(vec![String::from("key-manager")]),
    ..update(&policy.id)
  })
  .await
  .unwrap();
  assert!(
    !keyless
      .effective_capabilities
      .contains(&Capability::EncryptionKeyRotate)
  );

  // The policy writes' own checks: an unknown role, and an
  // explicit capability without a scope of its kind, are 400;
  // repeats are stored once. Control-plane roles and global
  // capabilities are grants like any other.
  let admin = user_client("policies-admin", true, Vec::new()).await;
  let create =
    |roles: &[&str], capabilities: &[Capability]| CreatePolicy {
      name: String::from("policies-refused"),
      enabled: true,
      groups: None,
      roles: Some(
        roles.iter().map(|role| role.to_string()).collect(),
      ),
      capabilities: Some(capabilities.to_vec()),
      environments: scope_all(),
      filesystems: None,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    };
  for (roles, capabilities) in [
    (&["no-such-role"][..], &[][..]),
    (&[][..], &[Capability::UserRead][..]),
  ] {
    let err = create(roles, capabilities)
      .resolve(&write_args(admin.clone()))
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{roles:?}");
  }
  for (roles, capabilities) in [
    (&["data-manager"][..], &[][..]),
    (&[][..], &[Capability::EnvironmentCreate][..]),
  ] {
    let accepted = create(roles, capabilities)
      .resolve(&write_args(admin.clone()))
      .await
      .unwrap();
    query::policy::delete_policy(accepted.id).await.unwrap();
  }
  let created = create(
    &["reader", " reader "],
    &[Capability::SecretCreate, Capability::SecretCreate],
  )
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(created.roles, ["reader"]);
  assert_eq!(created.capabilities, [Capability::SecretCreate]);
  query::policy::delete_policy(created.id).await.unwrap();

  let deleted = query::policy::delete_policy(policy.id.clone())
    .await
    .unwrap();
  assert_eq!(deleted.id.0, policy.id.0);
}

/// An UpdatePolicy changing nothing, for the struct update syntax.
fn update(
  id: &cicada_client::entities::policy::PolicyId,
) -> UpdatePolicy {
  UpdatePolicy {
    id: id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: None,
    managed_groups: None,
  }
}

/// Policy-driven permission checks (`crate::permission`):
/// filesystem grants (read / write), per-environment secret
/// grants, the disabled-policy and admin-bypass paths,
/// interpolation environment resolution, and the policy-scoped
/// filesystem listing.
pub(super) async fn permissions_suite() {
  use cicada_client::{
    api::write::UpdateFilesystem,
    entities::{
      device::DeviceRecord,
      provider::{ProviderId, ProviderKind},
    },
  };
  use mogh_error::StatusCode;

  use crate::{
    auth::middleware::Client,
    db::query::{
      filesystem::SourceChange, filesystem_source as fs_source,
      provider as fp,
    },
    encryption::Interpolation,
    permission::{client_interpolation, list_filesystems_for_client},
  };

  let admin = user_client("perm-admin", true, Vec::new()).await;
  let user =
    user_client("perm-user", false, vec![String::from("perm-devs")])
      .await;
  // Devices carry policies through their groups exactly like
  // users; the record itself need not exist in the database for
  // the permission checks.
  let device = Client::Device(DeviceRecord {
    id: cicada_client::entities::device::DeviceId::from_u128(
      crate::db::sql::new_id().as_u128(),
    ),
    name: String::from("perm-device"),
    public_keys: Vec::new(),
    enabled: true,
    groups: vec![String::from("perm-devs")],
    connected: false,
    periphery_version: None,
    agent: None,
    mounts: Vec::new(),
    last_seen_at: None,
    created_at: chrono::Utc::now(),
    updated_at: chrono::Utc::now(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  });

  let fs_a = filesystem("perm-fs-a").await;
  let fs_b = filesystem("perm-fs-b").await;
  let env_a = environment("perm-env-a").await;
  let env_b = environment("perm-env-b").await;

  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("perm-policy"),
    enabled: true,
    groups: Some(vec![String::from("perm-devs")]),
    roles: None,
    capabilities: Some(
      [Capability::SecretRead, Capability::FileRead]
        .into_iter()
        .chain(FILE_WRITES.iter().copied())
        .collect(),
    ),
    environments: scope(Some(vec![env_a.clone()])),
    filesystems: scope(Some(vec![fs_a.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  // The policy's capabilities: the reads, and the file and secret
  // writes as asked.
  let capabilities = |file_writes: bool, secret_writes: bool| {
    let mut capabilities =
      vec![Capability::SecretRead, Capability::FileRead];
    if file_writes {
      capabilities.extend(FILE_WRITES);
    }
    if secret_writes {
      capabilities.extend(SECRET_WRITES);
    }
    Some(capabilities)
  };
  let set_policy = |enabled: Option<bool>,
                    secret_writes: Option<bool>| {
    UpdatePolicy {
      enabled,
      capabilities: secret_writes
        .and_then(|secret_writes| capabilities(true, secret_writes)),
      ..update(&policy.id)
    }
  };

  // The granted filesystem: read and (the file writes) write,
  // for the user and the device sharing the group alike.
  ensure_client_filesystem_permission(&user, fs_a.id.clone(), false)
    .await
    .unwrap();
  ensure_client_filesystem_permission(&user, fs_a.id.clone(), true)
    .await
    .unwrap();
  ensure_client_filesystem_permission(&device, fs_a.id.clone(), true)
    .await
    .unwrap();
  // An ungranted filesystem is FORBIDDEN; admins bypass policies.
  let err = ensure_client_filesystem_permission(
    &user,
    fs_b.id.clone(),
    false,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  ensure_client_filesystem_permission(&admin, fs_b.id.clone(), true)
    .await
    .unwrap();

  // Secret reads need the environment granted; writes also need
  // the write capability on a granting policy.
  ensure_client_secret_permission(&user, &env_a, false)
    .await
    .unwrap();
  let err = ensure_client_secret_permission(&user, &env_a, true)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = ensure_client_secret_permission(&user, &env_b, false)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  ensure_client_secret_permission(&admin, &env_b, true)
    .await
    .unwrap();
  // Granting the secret writes turns writes on.
  query::policy::update_policy(set_policy(None, Some(true)))
    .await
    .unwrap();
  ensure_client_secret_permission(&user, &env_a, true)
    .await
    .unwrap();

  // A disabled policy grants nothing at all.
  query::policy::update_policy(set_policy(Some(false), None))
    .await
    .unwrap();
  let err = ensure_client_filesystem_permission(
    &user,
    fs_a.id.clone(),
    false,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = ensure_client_secret_permission(&user, &env_a, false)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  query::policy::update_policy(set_policy(Some(true), None))
    .await
    .unwrap();

  // `["*"]` scopes cover everything: the ungranted filesystem and
  // environment open up, the capabilities still gate writes, the
  // scoped listing goes unscoped, and unknown interpolation names
  // resolve to nothing, as for admins.
  query::policy::update_policy(UpdatePolicy {
    environments: scope_all(),
    filesystems: scope_all(),
    capabilities: capabilities(false, true),
    ..update(&policy.id)
  })
  .await
  .unwrap();
  ensure_client_filesystem_permission(&user, fs_b.id.clone(), false)
    .await
    .unwrap();
  let err = ensure_client_filesystem_permission(
    &device,
    fs_b.id.clone(),
    true,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  query::policy::update_policy(UpdatePolicy {
    capabilities: capabilities(true, true),
    ..update(&policy.id)
  })
  .await
  .unwrap();
  ensure_client_filesystem_permission(&device, fs_b.id.clone(), true)
    .await
    .unwrap();
  // The secret writes are on since above: reads and writes
  // everywhere.
  ensure_client_secret_permission(&user, &env_b, true)
    .await
    .unwrap();
  let unscoped = list_filesystems_for_client(
    &user,
    &[],
    Page::ALL,
    Default::default(),
    None,
  )
  .await
  .unwrap();
  assert!(unscoped.iter().any(|f| f.id.0 == fs_a.id.0));
  assert!(unscoped.iter().any(|f| f.id.0 == fs_b.id.0));
  match client_interpolation(
    &user,
    true,
    vec![
      String::from("perm-env-b"),
      String::from("perm-no-such-env"),
    ],
  )
  .await
  .unwrap()
  {
    Interpolation::Enabled { environments } => {
      assert_eq!(
        environments.iter().map(|e| &e.0).collect::<Vec<_>>(),
        vec![&env_b.0],
      );
    }
    other => panic!("expected enabled interpolation, got {other:?}"),
  }
  // The record reads back `["*"]`; back to the lists, the
  // previous scope returns.
  let record = query::policy::get_policy(policy.id.0.clone())
    .await
    .unwrap();
  assert_eq!(record.filesystems, ["*"]);
  assert_eq!(record.environments, ["*"]);
  query::policy::update_policy(UpdatePolicy {
    environments: scope(Some(vec![env_a.clone()])),
    filesystems: scope(Some(vec![fs_a.id.clone()])),
    ..update(&policy.id)
  })
  .await
  .unwrap();
  let err = ensure_client_filesystem_permission(
    &user,
    fs_b.id.clone(),
    false,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let err = ensure_client_secret_permission(&user, &env_b, false)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);

  // Interpolation: disabled requests skip resolution entirely.
  assert!(matches!(
    client_interpolation(
      &user,
      false,
      vec![String::from("perm-env-b")]
    )
    .await
    .unwrap(),
    Interpolation::Disabled,
  ));
  // For admins, names with no active environment resolve to
  // nothing rather than erroring.
  match client_interpolation(
    &admin,
    true,
    vec![String::from("perm-no-such-env")],
  )
  .await
  .unwrap()
  {
    Interpolation::Enabled { environments } => {
      assert!(environments.is_empty())
    }
    other => panic!("expected enabled interpolation, got {other:?}"),
  }
  // Non-admins resolve granted environments (request order kept)...
  match client_interpolation(
    &user,
    true,
    vec![String::from("perm-env-a")],
  )
  .await
  .unwrap()
  {
    Interpolation::Enabled { environments } => {
      assert_eq!(
        environments.iter().map(|e| &e.0).collect::<Vec<_>>(),
        vec![&env_a.0],
      );
    }
    other => panic!("expected enabled interpolation, got {other:?}"),
  }
  // ...and are denied ungranted or unknown ones, named in the
  // error (no policy can grant an unknown name).
  let err = client_interpolation(
    &user,
    true,
    vec![String::from("perm-env-a"), String::from("perm-env-b")],
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let message = format!("{:#}", err.error);
  assert!(message.contains("perm-env-b"), "{message}");
  assert!(!message.contains("perm-env-a"), "{message}");
  let err = client_interpolation(
    &user,
    true,
    vec![String::from("perm-no-such-env")],
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(
    format!("{:#}", err.error).contains("perm-no-such-env"),
    "{:#}",
    err.error
  );

  // The environment tree: a requested environment expands to its
  // ancestor chain (root first), and grants flow up, never down —
  // granted the child, the client reads what it inherits; granted
  // the parent alone, the child stays FORBIDDEN.
  let tree =
    query::environment::create_environment(CreateEnvironment {
      parent: None,
      name: String::from("perm-tree"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  let tree_prod =
    query::environment::create_environment(CreateEnvironment {
      parent: Some(tree.id.clone()),
      name: String::from("prod"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  let grant = |environments: Vec<EnvironmentId>| {
    query::policy::update_policy(UpdatePolicy {
      id: policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      roles: None,
      capabilities: None,
      environments: scope(Some(environments)),
      filesystems: None,
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
  };
  let resolved = |interpolation: Interpolation| match interpolation {
    Interpolation::Enabled { environments } => {
      environments.into_iter().map(|e| e.0).collect::<Vec<_>>()
    }
    other => panic!("expected enabled interpolation, got {other:?}"),
  };
  grant(vec![env_a.clone(), tree_prod.id.clone()])
    .await
    .unwrap();
  assert_eq!(
    resolved(
      client_interpolation(
        &user,
        true,
        vec![String::from("perm-tree/prod")]
      )
      .await
      .unwrap()
    ),
    [tree.id.0.clone(), tree_prod.id.0.clone()]
  );
  let err = client_interpolation(
    &user,
    true,
    vec![String::from("perm-tree")],
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  grant(vec![env_a.clone(), tree.id.clone()]).await.unwrap();
  let err = client_interpolation(
    &user,
    true,
    vec![String::from("perm-tree/prod")],
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert_eq!(
    resolved(
      client_interpolation(
        &user,
        true,
        vec![String::from("perm-tree")]
      )
      .await
      .unwrap()
    ),
    [tree.id.0.as_str()]
  );
  // An ancestor listed explicitly after its descendant is a
  // no-op; listed before, it stays first (admins, unscoped).
  assert_eq!(
    resolved(
      client_interpolation(
        &admin,
        true,
        vec![
          String::from("perm-tree/prod"),
          String::from("perm-tree")
        ]
      )
      .await
      .unwrap()
    ),
    [tree.id.0.clone(), tree_prod.id.0.clone()]
  );
  assert_eq!(
    resolved(
      client_interpolation(
        &admin,
        true,
        vec![
          String::from("perm-tree"),
          String::from("perm-env-a"),
          String::from("perm-tree/prod")
        ]
      )
      .await
      .unwrap()
    ),
    [tree.id.0.clone(), env_a.0.clone(), tree_prod.id.0.clone()]
  );

  // Interpolation takes environments by id as well as by path,
  // like every other environment reference (mount specs, the
  // loader's `?env=`, the terraform node data source): expanded
  // and checked the same way.
  grant(vec![env_a.clone(), tree_prod.id.clone()])
    .await
    .unwrap();
  assert_eq!(
    resolved(
      client_interpolation(&user, true, vec![tree_prod.id.0.clone()])
        .await
        .unwrap()
    ),
    [tree.id.0.clone(), tree_prod.id.0.clone()]
  );
  let err =
    client_interpolation(&user, true, vec![tree.id.0.clone()])
      .await
      .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  assert!(format!("{:#}", err.error).contains(&tree.id.0));
  assert_eq!(
    resolved(
      client_interpolation(
        &admin,
        true,
        vec![env_a.0.clone(), tree_prod.id.0.clone()]
      )
      .await
      .unwrap()
    ),
    [env_a.0.clone(), tree.id.0.clone(), tree_prod.id.0.clone()]
  );

  // The audit trail of an interpolated read resolves its
  // environments the way the read did: by id or by path, slashes
  // around a path tolerated, and expanded to the ancestors the
  // read inherited through (root first; the parent listed after
  // its child is already recorded). Each records the path it
  // resolved to (an id too), one resolving to nothing the
  // reference as given, slashes dropped.
  {
    use cicada_client::entities::log::{LogOperation, LogTargetKind};

    use crate::audit::{self, AuditTarget};
    let method = "PermTreeInterpolatedRead";
    audit::record(
      LogOperation::Read,
      method,
      &admin,
      TEST_IP,
      vec![
        AuditTarget::id(
          LogTargetKind::Node,
          &cicada_client::entities::node::NodeId::from_u128(
            crate::db::sql::new_id().as_u128(),
          ),
        )
        .unwrap()
        .interpolating(
          true,
          &[
            String::from("/perm-tree/prod/"),
            tree.id.0.clone(),
            String::from("perm-tree/nope"),
          ],
        ),
      ],
      None,
    );
    let logs = wait_logs(method, 1).await;
    let recorded = logs
      .first()
      .and_then(|log| log.target.as_ref())
      .expect("the read is recorded")
      .environments
      .iter()
      .map(|environment| {
        (
          environment.name.clone(),
          environment.id.as_ref().map(|id| id.0.clone()),
        )
      })
      .collect::<Vec<_>>();
    assert_eq!(
      recorded,
      [
        (String::from("perm-tree"), Some(tree.id.0.clone())),
        (
          String::from("perm-tree/prod"),
          Some(tree_prod.id.0.clone())
        ),
        (String::from("perm-tree/nope"), None),
      ]
    );
  }

  // The native reads over the tree, granted `perm-tree/prod` (and
  // perm-env-a) only.
  use cicada_client::api::{
    read::{FindSecret, GetEnvironment, ListEnvironments},
    write::UpdateSecret,
  };
  use mogh_resolver::Resolve as _;
  let tree_dev =
    query::environment::create_environment(CreateEnvironment {
      parent: Some(tree.id.clone()),
      name: String::from("dev"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  // ListEnvironments{parent}: the granted children only; an unknown
  // parent is the same empty listing to a scoped client as a
  // parent it is granted nothing under, and a 404 to an admin.
  let list_under = |client: &Client, parent: &str| {
    let body = ListEnvironments {
      terms: Vec::new(),
      parent: Some(EnvironmentId(String::from(parent))),
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    };
    let client = client.clone();
    async move {
      body.resolve(&read_args(client)).await.map(|environments| {
        environments
          .into_iter()
          .map(|environment| {
            (
              environment.path,
              environment
                .capabilities
                .contains(&Capability::SecretRead),
              environment
                .capabilities
                .contains(&Capability::SecretUpdate),
            )
          })
          .collect::<Vec<_>>()
      })
    }
  };
  let prod_listed =
    vec![(String::from("perm-tree/prod"), true, true)];
  assert_eq!(
    list_under(&user, "perm-tree").await.unwrap(),
    prod_listed
  );
  assert_eq!(
    list_under(&user, &tree.id.0).await.unwrap(),
    prod_listed
  );
  assert_eq!(
    list_under(&admin, "perm-tree").await.unwrap(),
    [
      (String::from("perm-tree/dev"), true, true),
      (String::from("perm-tree/prod"), true, true),
    ]
  );
  assert!(
    list_under(&user, "perm-tree/nope")
      .await
      .unwrap()
      .is_empty()
  );
  assert!(list_under(&user, &env_b.0).await.unwrap().is_empty());
  assert_eq!(
    list_under(&admin, "perm-tree/nope")
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );
  // GetEnvironment / FindSecret: to a scoped client, a missing
  // environment is the same 403 as an ungranted one, so its paths
  // cannot be probed; admins get the 404.
  let get_environment = |client: &Client, environment: &str| {
    let body = GetEnvironment {
      environment: String::from(environment),
    };
    let client = client.clone();
    async move { body.resolve(&read_args(client)).await }
  };
  let find_secret = |client: &Client, environment: &str| {
    let body = FindSecret {
      name: String::from("PERM_TREE_SECRET"),
      environment: String::from(environment),
    };
    let client = client.clone();
    async move { body.resolve(&read_args(client)).await }
  };
  let tree_secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      name: String::from("PERM_TREE_SECRET"),
      environment: tree_prod.id.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  get_environment(&user, "perm-tree/prod").await.unwrap();
  assert_eq!(
    find_secret(&user, "perm-tree/prod").await.unwrap().id.0,
    tree_secret.id.0
  );
  for missing_or_ungranted in ["perm-tree", "perm-tree/nope"] {
    assert_eq!(
      get_environment(&user, missing_or_ungranted)
        .await
        .unwrap_err()
        .status,
      StatusCode::FORBIDDEN,
      "{missing_or_ungranted}"
    );
    assert_eq!(
      find_secret(&user, missing_or_ungranted)
        .await
        .unwrap_err()
        .status,
      StatusCode::FORBIDDEN,
      "{missing_or_ungranted}"
    );
  }
  assert_eq!(
    get_environment(&admin, "perm-tree/nope")
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );
  assert_eq!(
    find_secret(&admin, "perm-tree/nope")
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );
  // A root named like another environment's id (nothing forbids
  // it) never shadows that id: the reference resolves to the one
  // environment, and FindSecret reads from the very environment
  // its permission check passed on. Granted the impostor alone,
  // the id stays FORBIDDEN rather than leaking the real
  // environment's secret.
  let impostor =
    query::environment::create_environment(CreateEnvironment {
      parent: None,
      name: tree_prod.id.0.clone(),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap();
  grant(vec![env_a.clone(), impostor.id.clone()])
    .await
    .unwrap();
  assert_eq!(
    find_secret(&user, &tree_prod.id.0)
      .await
      .unwrap_err()
      .status,
    StatusCode::FORBIDDEN
  );
  assert_eq!(
    find_secret(&admin, &tree_prod.id.0).await.unwrap().id.0,
    tree_secret.id.0
  );
  // Nor does the id reach a secret only the impostor holds:
  // granted the real environment, the read looks in it alone (a
  // 404 to the scoped client and to an admin alike), whichever
  // row a lookup matching id or path would have met first.
  query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      name: String::from("PERM_IMPOSTOR"),
      environment: impostor.id.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  grant(vec![env_a.clone(), tree_prod.id.clone()])
    .await
    .unwrap();
  for client in [&user, &admin] {
    let err = FindSecret {
      name: String::from("PERM_IMPOSTOR"),
      environment: tree_prod.id.0.clone(),
    }
    .resolve(&read_args(client.clone()))
    .await
    .unwrap_err();
    assert_eq!(err.status, StatusCode::NOT_FOUND, "{client}");
  }
  purge_env(&impostor.id).await;

  // UpdateSecret moves need write on both ends: a scoped writer
  // can neither pull a secret out of an environment it is not
  // granted, nor push one into it, and a parent's grant reaches
  // nothing below it.
  let other_secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      name: String::from("PERM_OTHER_SECRET"),
      environment: tree_dev.id.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  let move_secret =
    |id: &cicada_client::entities::secret::SecretId,
     to: &EnvironmentId| {
      let body = UpdateSecret {
        id: id.clone(),
        name: None,
        environment: Some(to.clone()),
        description: None,
      };
      let client = user.clone();
      async move { body.resolve(&write_args(client)).await }
    };
  let environment_of =
    |id: &cicada_client::entities::secret::SecretId| {
      let id = id.0.clone();
      async move {
        query::secret::get_secret(&id).await.unwrap().environment.0
      }
    };
  grant(vec![env_a.clone(), tree_prod.id.clone()])
    .await
    .unwrap();
  for (label, id, to, from) in [
    (
      "into granted",
      &other_secret.id,
      &tree_prod.id,
      &tree_dev.id,
    ),
    (
      "out of granted",
      &tree_secret.id,
      &tree_dev.id,
      &tree_prod.id,
    ),
  ] {
    let err = move_secret(id, to).await.unwrap_err();
    assert_eq!(err.status, StatusCode::FORBIDDEN, "{label}");
    assert_eq!(environment_of(id).await, from.0, "{label}");
  }
  // A destination that does not exist is the same 403 to it (the
  // grant is checked before the lookup); an admin gets the 404.
  let nowhere =
    EnvironmentId::from_u128(crate::db::sql::new_id().as_u128());
  let err = move_secret(&tree_secret.id, &nowhere).await.unwrap_err();
  assert_eq!(
    err.status,
    StatusCode::FORBIDDEN,
    "missing destination"
  );
  let err = UpdateSecret {
    id: tree_secret.id.clone(),
    name: None,
    environment: Some(nowhere),
    description: None,
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  grant(vec![env_a.clone(), tree.id.clone()]).await.unwrap();
  let err =
    move_secret(&other_secret.id, &tree.id).await.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "parent grant");
  assert_eq!(environment_of(&other_secret.id).await, tree_dev.id.0);
  // Granted both ends, the move lands.
  grant(vec![
    env_a.clone(),
    tree_prod.id.clone(),
    tree_dev.id.clone(),
  ])
  .await
  .unwrap();
  let moved =
    move_secret(&tree_secret.id, &tree_dev.id).await.unwrap();
  assert_eq!(moved.environment.0, tree_dev.id.0);

  // A granted environment archived since stays a 404 by its id,
  // which the client already holds (the Terraform provider's
  // gone-resource signal): only references outside the grants
  // fold into FORBIDDEN, a path among them, as a path names no
  // grant.
  query::environment::delete_environment(tree_prod.id.clone())
    .await
    .unwrap();
  let env_file = |environments: &[&str]| {
    let body = cicada_client::api::read::GetEnvironmentEnvFile {
      environments: environments
        .iter()
        .map(|environment| environment.to_string())
        .collect(),
      local_only: false,
    };
    let client = user.clone();
    async move {
      body
        .resolve(&read_args(client))
        .await
        .map(|_| ())
        .unwrap_err()
    }
  };
  let unknown =
    EnvironmentId::from_u128(crate::db::sql::new_id().as_u128());
  assert_eq!(
    get_environment(&user, &tree_prod.id.0)
      .await
      .unwrap_err()
      .status,
    StatusCode::NOT_FOUND
  );
  for granted_first in [
    vec![tree_prod.id.0.as_str()],
    vec![tree_dev.id.0.as_str(), tree_prod.id.0.as_str()],
  ] {
    assert_eq!(
      env_file(granted_first.as_slice()).await.status,
      StatusCode::NOT_FOUND,
      "{granted_first:?}"
    );
  }
  for hidden in ["perm-tree/prod", &tree.id.0, &unknown.0] {
    assert_eq!(
      get_environment(&user, hidden).await.unwrap_err().status,
      StatusCode::FORBIDDEN,
      "{hidden}"
    );
    assert_eq!(
      env_file(&[hidden]).await.status,
      StatusCode::FORBIDDEN,
      "{hidden}"
    );
  }
  // Nor does a secret move into it, even past the resolver's
  // check (which a concurrent archive can follow): the update
  // requires the destination active under its own lock.
  let err = query::secret::update_secret(
    UpdateSecret {
      id: tree_secret.id.clone(),
      name: None,
      environment: Some(tree_prod.id.clone()),
      description: None,
    },
    &tree_dev.id,
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);
  assert_eq!(environment_of(&tree_secret.id).await, tree_dev.id.0);
  query::environment::restore_environment(tree_prod.id.clone())
    .await
    .unwrap();

  grant(vec![env_a.clone()]).await.unwrap();
  for id in [tree_dev.id, tree_prod.id, tree.id] {
    query::environment::delete_environment(id.clone())
      .await
      .unwrap();
    query::environment::delete_environment(id).await.unwrap();
  }

  // The policy-scoped listing returns only granted filesystems;
  // admins get them all.
  let mine = list_filesystems_for_client(
    &user,
    &[],
    Page::ALL,
    Default::default(),
    None,
  )
  .await
  .unwrap();
  assert_eq!(
    mine.iter().map(|f| f.id.0.as_str()).collect::<Vec<_>>(),
    vec![fs_a.id.0.as_str()],
  );
  let all = list_filesystems_for_client(
    &admin,
    &[],
    Page::ALL,
    Default::default(),
    None,
  )
  .await
  .unwrap();
  assert!(all.iter().any(|f| f.id.0 == fs_a.id.0));
  assert!(all.iter().any(|f| f.id.0 == fs_b.id.0));

  // The scoped listing (list_filesystems_by_ids) honors the same
  // terms / page / sort / provider filters as the admin one, on
  // top of the id narrowing: granted both filesystems, terms pick
  // one, a name-sorted page of one lands on the second, the
  // descending sort reverses, and the provider filter keeps the
  // sourced one.
  query::policy::update_policy(UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: None,
    filesystems: scope(Some(vec![fs_a.id.clone(), fs_b.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let ids = |filesystems: Vec<
    cicada_client::entities::filesystem::FilesystemRecord,
  >| {
    filesystems.into_iter().map(|f| f.id.0).collect::<Vec<_>>()
  };
  let name_sort = |desc| Sort {
    by: cicada_client::entities::filesystem::FilesystemSortBy::Name,
    desc,
  };
  let listed = list_filesystems_for_client(
    &user,
    &[String::from("perm-fs-b")],
    Page::ALL,
    name_sort(None),
    None,
  )
  .await
  .unwrap();
  assert_eq!(ids(listed), [fs_b.id.0.as_str()]);
  let listed = list_filesystems_for_client(
    &user,
    &[],
    Page { limit: 1, page: 1 },
    name_sort(None),
    None,
  )
  .await
  .unwrap();
  assert_eq!(ids(listed), [fs_b.id.0.as_str()]);
  let listed = list_filesystems_for_client(
    &user,
    &[String::from("perm-fs")],
    Page::ALL,
    name_sort(Some(true)),
    None,
  )
  .await
  .unwrap();
  assert_eq!(ids(listed), [fs_b.id.0.as_str(), fs_a.id.0.as_str()]);
  // Source fs_b from a provider, so the provider filter has a hit.
  let provider = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: crate::db::sql::new_id(),
    name: String::from("perm-fp"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://example.com"),
    poll_interval_secs: 300,
    token_path: None,
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  query::filesystem::update_filesystem(
    &UpdateFilesystem {
      source_environments: None,
      id: fs_b.id.clone(),
      name: None,
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
      clear_source: None,
    },
    SourceChange::Set(fs_source::Source {
      environments: Vec::new(),
      filesystem: fs_b.id.clone(),
      provider: provider.id.clone(),
      repo: String::from("org/perm"),
      git_ref: None,
      subpath: String::new(),
      synced_commit: None,
    }),
  )
  .await
  .unwrap();
  let listed = list_filesystems_for_client(
    &user,
    &[],
    Page::ALL,
    name_sort(None),
    Some(&provider.id),
  )
  .await
  .unwrap();
  assert_eq!(ids(listed), [fs_b.id.0.as_str()]);
  let other_provider =
    ProviderId::from_u128(crate::db::sql::new_id().as_u128());
  let listed = list_filesystems_for_client(
    &user,
    &[],
    Page::ALL,
    name_sort(None),
    Some(&other_provider),
  )
  .await
  .unwrap();
  assert!(listed.is_empty());

  // Purge the fixtures so later suites see an unchanged db.
  query::policy::delete_policy(policy.id.clone())
    .await
    .unwrap();
  for fs in [fs_a.id, fs_b.id] {
    query::filesystem::delete_filesystem(fs.clone())
      .await
      .unwrap();
    query::filesystem::delete_filesystem(fs).await.unwrap();
  }
  fp::delete_provider(provider.id.0.clone()).await.unwrap();
  fp::delete_provider(provider.id.0).await.unwrap();
  for env in [env_a, env_b] {
    query::environment::delete_environment(env.clone())
      .await
      .unwrap();
    query::environment::delete_environment(env).await.unwrap();
  }
}

/// The per-client `write` flag of filesystem records
/// (`FilesystemRecord::write`): every read and listing fills it
/// from the caller's grants (admins: always set), and the write
/// responses set it for the client that just wrote.
pub(super) async fn filesystem_write_flag_suite() {
  use cicada_client::{
    api::{
      read::{
        ArchiveItem, GetFilesystem, ListArchive,
        ListArchivedFilesystems, ListFilesystems, Search,
      },
      write::{
        DeleteFilesystem, RestoreFilesystem, UpdateFilesystem,
      },
    },
    entities::{
      CheckpointingMode,
      filesystem::{FilesystemId, FilesystemRecord},
    },
  };
  use mogh_resolver::Resolve as _;

  use crate::auth::middleware::Client;

  let admin = user_client("wflag-admin", true, Vec::new()).await;
  let member = user_client(
    "wflag-member",
    false,
    vec![String::from("wflag-group")],
  )
  .await;
  let read_only = filesystem("wflag-read").await;
  let writable = filesystem("wflag-write").await;
  // Two policies of the member's group: one grants reading its
  // filesystem, the other writing its own.
  for (name, granted, filesystem_write) in [
    ("wflag-reads", &read_only, false),
    ("wflag-writes", &writable, true),
  ] {
    query::policy::create_policy(CreatePolicy {
      name: String::from(name),
      enabled: true,
      groups: Some(vec![String::from("wflag-group")]),
      roles: Some(vec![String::from(if filesystem_write {
        "writer"
      } else {
        "reader"
      })]),
      capabilities: None,
      environments: None,
      filesystems: scope(Some(vec![granted.id.clone()])),
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
    .await
    .unwrap();
  }
  // Whether the client holds `file:update` on the filesystem, by
  // the record's per-client capabilities.
  let writes = |record: &FilesystemRecord| {
    record.capabilities.contains(&Capability::FileUpdate)
  };
  // The flags of the two filesystems among `records`, (read only,
  // writable); None when one is not listed.
  let flags = |records: Vec<&FilesystemRecord>| {
    let flag = |id: &FilesystemId| {
      records.iter().find(|r| r.id == *id).map(|r| writes(r))
    };
    (flag(&read_only.id), flag(&writable.id))
  };

  // By id.
  let get = async |client: &Client, id: &FilesystemId| {
    writes(
      &GetFilesystem { id: id.0.clone() }
        .resolve(&read_args(client.clone()))
        .await
        .unwrap(),
    )
  };
  assert!(!get(&member, &read_only.id).await);
  assert!(get(&member, &writable.id).await);
  // By name too.
  assert!(!writes(
    &GetFilesystem {
      id: String::from("wflag-read")
    }
    .resolve(&read_args(member.clone()))
    .await
    .unwrap()
  ));
  assert!(get(&admin, &read_only.id).await);
  assert!(get(&admin, &writable.id).await);

  // Listed and searched.
  let list = async |client: &Client| {
    ListFilesystems {
      terms: vec![String::from("wflag-")],
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
      provider: None,
    }
    .resolve(&read_args(client.clone()))
    .await
    .unwrap()
  };
  assert_eq!(
    flags(list(&member).await.iter().collect()),
    (Some(false), Some(true))
  );
  assert_eq!(
    flags(list(&admin).await.iter().collect()),
    (Some(true), Some(true))
  );
  let found = Search {
    keyword: String::from("wflag-"),
  }
  .resolve(&read_args(member.clone()))
  .await
  .unwrap();
  assert_eq!(
    flags(found.filesystems.iter().collect()),
    (Some(false), Some(true))
  );

  // The filesystem's own settings, archive and restore are the
  // control plane's: refused to the member's file capabilities,
  // and the admin's writes answer every capability.
  let update = UpdateFilesystem {
    id: writable.id.clone(),
    name: None,
    checkpointing: Some(CheckpointingMode::Disabled),
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
    source_environments: None,
    clear_source: None,
  };
  let err = update
    .clone()
    .resolve(&write_args(member.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);
  let updated =
    update.resolve(&write_args(admin.clone())).await.unwrap();
  assert!(writes(&updated));
  let err = DeleteFilesystem {
    id: writable.id.clone(),
  }
  .resolve(&write_args(member.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);
  for filesystem in [&writable, &read_only] {
    let archived = DeleteFilesystem {
      id: filesystem.id.clone(),
    }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
    assert!(archived.archived.is_some() && writes(&archived));
  }

  // The archive listings, for the member's grants.
  let archived = ListArchivedFilesystems {
    terms: vec![String::from("wflag-")],
    limit: Some(0),
    page: None,
  }
  .resolve(&read_args(member.clone()))
  .await
  .unwrap();
  assert_eq!(
    flags(archived.iter().map(|item| &item.filesystem).collect()),
    (Some(false), Some(true))
  );
  let archive = ListArchive {}
    .resolve(&read_args(member.clone()))
    .await
    .unwrap();
  assert_eq!(
    flags(
      archive
        .iter()
        .filter_map(|item| match item {
          ArchiveItem::Filesystem(item) => Some(&item.filesystem),
          _ => None,
        })
        .collect()
    ),
    (Some(false), Some(true))
  );

  for filesystem in [&writable, &read_only] {
    let restored = RestoreFilesystem {
      id: filesystem.id.clone(),
    }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
    assert!(restored.archived.is_none() && writes(&restored));
  }
}

/// Implied group access ([query::group::ImpliedGrants]): a group
/// reads the active environment at its path and the active
/// filesystem of its name without a policy, for users and devices
/// alike. Read only, exact (no descendants, no id or trimmed
/// spelling), following renames, not covering archived rows, on top
/// of the policies, and off with `disable_implied_group_access`
/// (the [crate::permission::grants_of] flag, which
/// [crate::permission::ImpliedGroupAccess] sets per client kind).
pub(super) async fn implied_access_suite() {
  use cicada_client::{
    api::{
      read::ListEnvironments,
      write::{UpdateEnvironment, UpdateFilesystem},
    },
    entities::{device::DeviceRecord, filesystem::FilesystemId},
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  use crate::{
    auth::middleware::Client,
    db::query::filesystem::SourceChange,
    encryption::Interpolation,
    permission::{
      Access, ImpliedGroupAccess, client_grants_with,
      client_interpolation, grants_of, list_filesystems_for_client,
      permitted_environment,
    },
  };

  let device = |groups: &[&str]| {
    Client::Device(DeviceRecord {
      id: cicada_client::entities::device::DeviceId::from_u128(
        crate::db::sql::new_id().as_u128(),
      ),
      name: String::from("implied-device"),
      public_keys: Vec::new(),
      enabled: true,
      groups: groups.iter().map(|g| g.to_string()).collect(),
      connected: false,
      periphery_version: None,
      agent: None,
      mounts: Vec::new(),
      last_seen_at: None,
      created_at: chrono::Utc::now(),
      updated_at: chrono::Utc::now(),
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    })
  };
  let reads_env = async |client: &Client, env: &EnvironmentId| {
    ensure_client_secret_permission(client, env, false)
      .await
      .map_err(|e| e.status)
  };
  let writes_env = async |client: &Client, env: &EnvironmentId| {
    ensure_client_secret_permission(client, env, true)
      .await
      .map_err(|e| e.status)
  };
  let reads_fs = async |client: &Client, fs: &FilesystemId| {
    ensure_client_filesystem_permission(client, fs.clone(), false)
      .await
      .map_err(|e| e.status)
  };
  let writes_fs = async |client: &Client, fs: &FilesystemId| {
    ensure_client_filesystem_permission(client, fs.clone(), true)
      .await
      .map_err(|e| e.status)
  };
  let denied = Err(StatusCode::FORBIDDEN);
  let resolved = |interpolation: Interpolation| match interpolation {
    Interpolation::Enabled { environments } => {
      environments.into_iter().map(|e| e.0).collect::<Vec<_>>()
    }
    other => panic!("expected enabled interpolation, got {other:?}"),
  };

  let env = environment("imp-app").await;
  let prod =
    query::environment::create_environment(CreateEnvironment {
      parent: Some(env.clone()),
      name: String::from("prod"),
      description: String::new(),
      encryption_key: None,
    })
    .await
    .unwrap()
    .id;
  let other_env = environment("imp-other").await;
  let fs = filesystem("imp-app").await;
  let other_fs = filesystem("imp-other").await;

  let user =
    user_client("implied-user", false, vec![String::from("imp-app")])
      .await;
  let member = device(&["imp-app"]);

  // The group's namesakes: read, never write, for the user and the
  // device alike. Nothing else.
  for client in [&user, &member] {
    assert_eq!(reads_env(client, &env).await, Ok(()));
    assert_eq!(reads_fs(client, &fs.id).await, Ok(()));
    assert_eq!(writes_env(client, &env).await, denied);
    assert_eq!(writes_fs(client, &fs.id).await, denied);
    assert_eq!(reads_env(client, &other_env).await, denied);
    assert_eq!(reads_fs(client, &other_fs.id).await, denied);
    // Grants flow up, never down: the child stays out of reach.
    assert_eq!(reads_env(client, &prod).await, denied);
  }

  // The scoped listings carry them, read only.
  let listed = list_filesystems_for_client(
    &user,
    &[],
    Page::ALL,
    Default::default(),
    None,
  )
  .await
  .unwrap();
  assert_eq!(
    listed
      .iter()
      .map(|f| {
        (
          f.id.0.as_str(),
          f.capabilities.contains(&Capability::FileUpdate),
        )
      })
      .collect::<Vec<_>>(),
    [(fs.id.0.as_str(), false)]
  );
  let environments = ListEnvironments {
    terms: vec![String::from("imp-")],
    parent: None,
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&read_args(user.clone()))
  .await
  .unwrap();
  assert_eq!(
    environments
      .iter()
      .map(|e| {
        (
          e.path.as_str(),
          e.capabilities.contains(&Capability::SecretRead),
          e.capabilities.contains(&Capability::SecretUpdate),
        )
      })
      .collect::<Vec<_>>(),
    [("imp-app", true, false)]
  );

  // Interpolation takes the namesake, and refuses the child.
  assert_eq!(
    resolved(
      client_interpolation(
        &member,
        true,
        vec![String::from("imp-app")]
      )
      .await
      .unwrap()
    ),
    [env.0.as_str()]
  );
  assert_eq!(
    client_interpolation(
      &member,
      true,
      vec![String::from("imp-app/prod")]
    )
    .await
    .unwrap_err()
    .status,
    StatusCode::FORBIDDEN
  );

  // A group of the child's path reads the child, and through it
  // what it inherits, but not the parent itself, and no filesystem
  // (filesystem names hold no `/`).
  let prod_member = device(&["imp-app/prod"]);
  assert_eq!(reads_env(&prod_member, &prod).await, Ok(()));
  assert_eq!(reads_env(&prod_member, &env).await, denied);
  assert_eq!(reads_fs(&prod_member, &fs.id).await, denied);
  assert_eq!(
    resolved(
      client_interpolation(
        &prod_member,
        true,
        vec![String::from("imp-app/prod")]
      )
      .await
      .unwrap()
    ),
    [env.0.clone(), prod.0.clone()]
  );

  // Exact matches only: another case, a reference spelling (slashes
  // around the path, the id), or whitespace reach nothing.
  for group in [
    String::from("Imp-App"),
    String::from("/imp-app/"),
    String::from(" imp-app"),
    env.0.clone(),
    fs.id.0.clone(),
  ] {
    let client = device(&[group.as_str()]);
    assert_eq!(reads_env(&client, &env).await, denied, "{group}");
    assert_eq!(reads_fs(&client, &fs.id).await, denied, "{group}");
  }

  // The access follows the names: renamed away, the group loses
  // it; renamed back, it has it again.
  let rename_env = |name: &str| UpdateEnvironment {
    id: env.clone(),
    name: Some(String::from(name)),
    parent: None,
    description: None,
    encryption_key: None,
  };
  let rename_fs = |name: &str| UpdateFilesystem {
    source_environments: None,
    id: fs.id.clone(),
    name: Some(String::from(name)),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
    clear_source: None,
  };
  query::environment::update_environment(&rename_env("imp-moved"))
    .await
    .unwrap();
  query::filesystem::update_filesystem(
    &rename_fs("imp-moved"),
    SourceChange::Keep,
  )
  .await
  .unwrap();
  assert_eq!(reads_env(&member, &env).await, denied);
  assert_eq!(reads_fs(&member, &fs.id).await, denied);
  // The child moved with its parent: `imp-moved/prod` now.
  assert_eq!(reads_env(&prod_member, &prod).await, denied);
  // The new names imply access to their own namesake groups.
  let moved = device(&["imp-moved", "imp-moved/prod"]);
  assert_eq!(reads_env(&moved, &env).await, Ok(()));
  assert_eq!(reads_env(&moved, &prod).await, Ok(()));
  assert_eq!(reads_fs(&moved, &fs.id).await, Ok(()));
  query::environment::update_environment(&rename_env("imp-app"))
    .await
    .unwrap();
  query::filesystem::update_filesystem(
    &rename_fs("imp-app"),
    SourceChange::Keep,
  )
  .await
  .unwrap();
  assert_eq!(reads_env(&member, &env).await, Ok(()));
  assert_eq!(reads_fs(&member, &fs.id).await, Ok(()));
  assert_eq!(reads_env(&prod_member, &prod).await, Ok(()));

  // Archived rows are not covered (a policy grant outlives the
  // archive, implied access does not): FORBIDDEN by id, until the
  // restore brings it back.
  query::environment::delete_environment(prod.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  assert_eq!(reads_env(&prod_member, &prod).await, denied);
  assert_eq!(reads_fs(&member, &fs.id).await, denied);
  // By id, the archived environment is FORBIDDEN to the client only
  // implied it, where a policy grant (by id, outliving the archive)
  // answers the NOT_FOUND of a missing environment.
  let archive_policy = query::policy::create_policy(CreatePolicy {
    name: String::from("implied-archive-grant"),
    enabled: true,
    groups: Some(vec![String::from("imp-archive-grant")]),
    roles: None,
    capabilities: Some(vec![Capability::SecretRead]),
    environments: scope(Some(vec![prod.clone()])),
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let by_id = async |client: &Client| {
    let access = Access::of(client).await.unwrap();
    permitted_environment(&access, Capability::SecretRead, &prod.0)
      .await
      .map(|_| ())
      .map_err(|e| e.status)
  };
  assert_eq!(by_id(&prod_member).await, denied);
  assert_eq!(
    by_id(&device(&["imp-archive-grant"])).await,
    Err(StatusCode::NOT_FOUND)
  );
  query::policy::delete_policy(archive_policy.id)
    .await
    .unwrap();
  query::environment::restore_environment(prod.clone())
    .await
    .unwrap();
  query::filesystem::restore_filesystem(fs.id.clone())
    .await
    .unwrap();
  assert_eq!(reads_env(&prod_member, &prod).await, Ok(()));
  assert_eq!(reads_fs(&member, &fs.id).await, Ok(()));

  // A policy adds write on top, and its removal leaves the read.
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("implied-writers"),
    enabled: true,
    groups: Some(vec![String::from("imp-app")]),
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
    environments: scope(Some(vec![env.clone()])),
    filesystems: scope(Some(vec![fs.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  assert_eq!(writes_env(&member, &env).await, Ok(()));
  assert_eq!(writes_fs(&member, &fs.id).await, Ok(()));
  query::policy::delete_policy(policy.id).await.unwrap();
  assert_eq!(writes_env(&member, &env).await, denied);
  assert_eq!(reads_env(&member, &env).await, Ok(()));

  // `disable_implied_group_access`: the policies alone grant.
  let groups = [String::from("imp-app")];
  let on = grants_of(&groups, true, false).await.unwrap();
  assert!(on.access().allows(Capability::SecretRead, &env));
  assert!(on.access().allows(Capability::FileRead, &fs.id));
  let off = grants_of(&groups, false, false).await.unwrap();
  assert!(!off.access().allows(Capability::SecretRead, &env));
  assert!(!off.access().allows(Capability::FileRead, &fs.id));

  // `disable_user_implied_group_access` /
  // `disable_device_implied_group_access`: the client's kind picks
  // its flag, through the same grants.
  let users_only = ImpliedGroupAccess {
    users: true,
    devices: false,
  };
  let devices_only = ImpliedGroupAccess {
    users: false,
    devices: true,
  };
  for (implied, client, expected) in [
    (users_only, &user, true),
    (users_only, &member, false),
    (devices_only, &user, false),
    (devices_only, &member, true),
  ] {
    let grants = client_grants_with(client, implied).await.unwrap();
    assert_eq!(
      grants.access().allows(Capability::SecretRead, &env),
      expected
    );
    assert_eq!(
      grants.access().allows(Capability::FileRead, &fs.id),
      expected
    );
  }

  for id in [&prod, &env, &other_env] {
    purge_env(id).await;
  }
  purge_fs(&fs.id).await;
  purge_fs(&other_fs.id).await;
}

/// The user side of the WrapKey / UnwrapKey grant
/// ([crate::permission::usable_kms_key]): a flagged key serves
/// admins, the users a policy grants `encryption_key:wrap` on it (by
/// list, or every key with `["*"]`) and the members of a group of
/// its name
/// (implied access), while everyone else is refused with 403 — the
/// same 403 as for a key that does not exist, so a scoped user
/// cannot probe the keys outside its grants (an unscoped one gets
/// the 404). The key's own gates (the flag, the archive) come after
/// the grant, a purge drops the grant, and `ListGroups` names the
/// key a group implies.
pub(super) async fn kms_grant_suite() {
  use cicada_client::{
    api::{
      read::{UnwrapKey, WrapKey},
      write::{
        DeleteEncryptionKey, RestoreEncryptionKey,
        UpdateEncryptionKey,
      },
    },
    entities::encryption_key::EncryptionKeyId,
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  use crate::{
    auth::middleware::Client,
    permission::{ImpliedGroupAccess, client_grants_with},
  };

  let super_admin = admin_client("kms-grant-super").await;
  let admin = user_client("kms-grant-admin", true, Vec::new()).await;
  // Seeded keys hold real material in the registry, so they wrap.
  let kek = seeded_memory_key("kms-grant-kek", 121).await;
  let other = seeded_memory_key("kms-grant-other", 122).await;
  let unflagged = seeded_memory_key("kms-grant-unflagged", 123).await;
  for key in [&kek, &other] {
    set_kms_key(&key.id, true)
      .resolve(&write_args(super_admin.clone()))
      .await
      .unwrap();
  }
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("kms-grant-policy"),
    enabled: true,
    groups: Some(vec![String::from("kms-grant-readers")]),
    roles: None,
    capabilities: Some(vec![Capability::EncryptionKeyWrap]),
    environments: None,
    filesystems: None,
    // A repeated id is stored once.
    encryption_keys: scope(Some(vec![
      kek.id.clone(),
      kek.id.clone(),
    ])),
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  assert_eq!(policy.encryption_keys, std::slice::from_ref(&kek.id.0));
  assert_eq!(policy.encryption_key_names, vec!["kms-grant-kek"]);
  let granted = user_client(
    "kms-grant-user",
    false,
    vec![String::from("kms-grant-readers")],
  )
  .await;
  let stranger = user_client(
    "kms-grant-stranger",
    false,
    vec![String::from("kms-grant-nobody")],
  )
  .await;
  // Implied access: a group of the key's name.
  let namesake = user_client(
    "kms-grant-namesake",
    false,
    vec![String::from("kms-grant-other")],
  )
  .await;

  let material = data_encoding::BASE64.encode(&[9u8; 32]);
  let wrap = async |client: &Client, key: &str| {
    WrapKey {
      key: String::from(key),
      plaintext: material.clone(),
      context: String::from("kms-grant"),
    }
    .resolve(&read_args(client.clone()))
    .await
  };
  let unwrap = async |client: &Client, key: &str, blob: &str| {
    UnwrapKey {
      key: String::from(key),
      blob: String::from(blob),
      context: String::from("kms-grant"),
    }
    .resolve(&read_args(client.clone()))
    .await
  };
  fn status<T>(result: mogh_error::Result<T>) -> Option<StatusCode> {
    result.err().map(|e| e.status)
  }
  let denied = Some(StatusCode::FORBIDDEN);

  // The granted key wraps and unwraps, by name and by id.
  let blob = wrap(&granted, "kms-grant-kek").await.unwrap().blob;
  let back = unwrap(&granted, &kek.id.0, &blob).await.unwrap();
  assert_eq!(back.plaintext, material);
  // Admins need no grant.
  wrap(&admin, &kek.id.0).await.unwrap();
  wrap(&super_admin, "kms-grant-other").await.unwrap();

  // Not granted: 403, flagged or not, by id or by name — and a key
  // that does not exist is the same 403 to a scoped user (no
  // existence oracle), the 404 to an unscoped one.
  let missing_id = EncryptionKeyId::from_u128(1).0;
  for key in [
    other.id.0.as_str(),
    "kms-grant-other",
    unflagged.id.0.as_str(),
    "kms-grant-unflagged",
    "kms-grant-missing",
    missing_id.as_str(),
  ] {
    assert_eq!(
      status(wrap(&granted, key).await),
      denied,
      "wrap {key}"
    );
    assert_eq!(
      status(unwrap(&granted, key, &blob).await),
      denied,
      "unwrap {key}"
    );
  }
  for key in [kek.id.0.as_str(), "kms-grant-kek"] {
    assert_eq!(status(wrap(&stranger, key).await), denied, "{key}");
  }
  let refused = wrap(&granted, &other.id.0).await.err().unwrap();
  assert!(
    format!("{:#}", refused.error).contains("Permission denied"),
    "{:#}",
    refused.error
  );
  assert_eq!(
    status(wrap(&admin, "kms-grant-missing").await),
    Some(StatusCode::NOT_FOUND)
  );
  assert_eq!(
    status(wrap(&admin, &missing_id).await),
    Some(StatusCode::NOT_FOUND)
  );

  // The grant comes first, the flag second: a granted key without
  // the flag is the flag's 403, which may name the key.
  let update = |enabled: Option<bool>,
                encryption_keys: Option<Vec<String>>| {
    UpdatePolicy {
      enabled,
      encryption_keys,
      ..update(&policy.id)
    }
  };
  let both =
    || scope(Some(vec![unflagged.id.clone(), kek.id.clone()]));
  let widened = query::policy::update_policy(update(None, both()))
    .await
    .unwrap();
  // Names ordered, index aligned with the ids.
  assert_eq!(
    widened.encryption_key_names,
    vec!["kms-grant-kek", "kms-grant-unflagged"]
  );
  assert_eq!(
    widened.encryption_keys,
    [kek.id.0.clone(), unflagged.id.0.clone()]
  );
  let unserved =
    wrap(&granted, "kms-grant-unflagged").await.err().unwrap();
  assert_eq!(unserved.status, StatusCode::FORBIDDEN);
  assert!(
    format!("{:#}", unserved.error).contains("does not serve"),
    "{:#}",
    unserved.error
  );

  // Implied access: the group of the key's name uses that key and
  // nothing else, while implied access is on for users.
  wrap(&namesake, "kms-grant-other").await.unwrap();
  let implied_blob = wrap(&namesake, &other.id.0).await.unwrap().blob;
  unwrap(&namesake, "kms-grant-other", &implied_blob)
    .await
    .unwrap();
  assert_eq!(status(wrap(&namesake, "kms-grant-kek").await), denied);
  assert_eq!(status(wrap(&namesake, &kek.id.0).await), denied);
  let on = client_grants_with(
    &namesake,
    ImpliedGroupAccess {
      users: true,
      devices: true,
    },
  )
  .await
  .unwrap()
  .access();
  assert!(
    on.allows(Capability::EncryptionKeyWrap, &other.id)
      && !on.allows(Capability::EncryptionKeyWrap, &kek.id)
  );
  let off = client_grants_with(
    &namesake,
    ImpliedGroupAccess {
      users: false,
      devices: true,
    },
  )
  .await
  .unwrap()
  .access();
  assert!(!off.allows(Capability::EncryptionKeyWrap, &other.id));
  // The implied grant is read from the groups, so `ListGroups`
  // names the key.
  let groups = query::group::list_groups(
    &[String::from("kms-grant-other")],
    Page::ALL,
    true,
  )
  .await
  .unwrap();
  let group = groups
    .iter()
    .find(|g| g.name == "kms-grant-other")
    .expect("the namesake's group");
  assert_eq!(
    group.encryption_key.as_ref().map(|k| k.0.as_str()),
    Some(other.id.0.as_str())
  );

  // `["*"]`: every key, current and future; the user is unscoped
  // meanwhile (a missing key is its 404).
  let all = query::policy::update_policy(update(None, scope_all()))
    .await
    .unwrap();
  assert_eq!(all.encryption_keys, ["*"]);
  wrap(&granted, "kms-grant-other").await.unwrap();
  assert_eq!(
    status(wrap(&granted, "kms-grant-missing").await),
    Some(StatusCode::NOT_FOUND)
  );
  assert_eq!(
    status(wrap(&stranger, "kms-grant-other").await),
    denied
  );
  let narrowed = query::policy::update_policy(update(None, both()))
    .await
    .unwrap();
  assert_eq!(narrowed.encryption_keys.len(), 2);
  assert_eq!(status(wrap(&granted, "kms-grant-other").await), denied);

  // A disabled policy grants nothing.
  query::policy::update_policy(update(Some(false), None))
    .await
    .unwrap();
  assert_eq!(status(wrap(&granted, "kms-grant-kek").await), denied);
  query::policy::update_policy(update(Some(true), None))
    .await
    .unwrap();
  wrap(&granted, "kms-grant-kek").await.unwrap();

  let archive = async |id: &EncryptionKeyId| {
    DeleteEncryptionKey { id: id.clone() }
      .resolve(&write_args(super_admin.clone()))
      .await
      .unwrap()
  };
  // Implied access covers active keys alone: the namesake loses
  // its key while archived, by id and by name, and gets it back
  // with the restore.
  archive(&other.id).await;
  assert_eq!(status(wrap(&namesake, &other.id.0).await), denied);
  assert_eq!(
    status(wrap(&namesake, "kms-grant-other").await),
    denied
  );
  RestoreEncryptionKey {
    id: other.id.clone(),
  }
  .resolve(&write_args(super_admin.clone()))
  .await
  .unwrap();
  // The archive unloaded the Memory key; a restore does not load
  // it back (Initialize would, with real material), so the seeded
  // material goes back in by hand.
  crate::encryption::encryption_keys().insert(
    other.id.0.clone(),
    mogh_encryption::Key::from_bytes(&mut [122u8; 32]),
    Default::default(),
  );
  wrap(&namesake, &other.id.0).await.unwrap();

  // A rename moves implied access (the group's name names no key
  // any more, and `ListGroups` says so), while a policy grant
  // follows the id and its read-back name follows the key.
  let rename = async |id: &EncryptionKeyId, name: &str| {
    UpdateEncryptionKey {
      name: Some(String::from(name)),
      default: None,
      ..set_default_key(id, false)
    }
    .resolve(&write_args(super_admin.clone()))
    .await
    .unwrap()
  };
  rename(&other.id, "kms-grant-other-renamed").await;
  assert_eq!(status(wrap(&namesake, &other.id.0).await), denied);
  assert_eq!(
    status(wrap(&namesake, "kms-grant-other-renamed").await),
    denied
  );
  let groups = query::group::list_groups(
    &[String::from("kms-grant-other")],
    Page::ALL,
    true,
  )
  .await
  .unwrap();
  assert!(
    groups
      .iter()
      .find(|g| g.name == "kms-grant-other")
      .expect("the namesake's group")
      .encryption_key
      .is_none()
  );
  rename(&kek.id, "kms-grant-kek-renamed").await;
  wrap(&granted, "kms-grant-kek-renamed").await.unwrap();
  wrap(&granted, &kek.id.0).await.unwrap();
  let renamed = query::policy::get_policy(policy.id.0.clone())
    .await
    .unwrap();
  assert_eq!(
    renamed.encryption_key_names,
    vec!["kms-grant-kek-renamed", "kms-grant-unflagged"]
  );

  // The grant outlives the archive: the archived key's id answers
  // the archive's 409 to its grantee, while its name addresses
  // nothing (the scoped 403, an admin's 404). A purge drops the
  // grant with the key.
  archive(&kek.id).await;
  assert_eq!(
    status(wrap(&granted, &kek.id.0).await),
    Some(StatusCode::CONFLICT)
  );
  assert_eq!(
    status(wrap(&granted, "kms-grant-kek-renamed").await),
    denied
  );
  assert_eq!(
    status(wrap(&admin, "kms-grant-kek-renamed").await),
    Some(StatusCode::NOT_FOUND)
  );
  archive(&kek.id).await;
  let purged = query::policy::get_policy(policy.id.0.clone())
    .await
    .unwrap();
  assert_eq!(
    purged.encryption_keys,
    std::slice::from_ref(&unflagged.id.0)
  );
  assert_eq!(
    purged.encryption_key_names,
    vec!["kms-grant-unflagged"]
  );
  assert_eq!(
    status(wrap(&granted, &kek.id.0).await),
    denied,
    "a purged id is no grant"
  );

  // Cleanup: the policy, and the keys for good.
  query::policy::delete_policy(policy.id.clone())
    .await
    .unwrap();
  for key in [&other, &unflagged] {
    archive(&key.id).await;
    archive(&key.id).await;
  }
}

/// Write does not imply read. A write-only grant (`secret:create` /
/// `secret:update`, `file:create`) writes, sees the names its
/// capabilities imply, and is answered without the values: the
/// reads of the values, and the writes diffing against them (the
/// env file import), are refused.
pub(super) async fn write_only_suite() {
  use cicada_client::{
    api::{
      read::{GetNode, GetSecret, ListNodes, ListSecrets},
      write::{
        CreateNode, CreateSecret, UpdateEnvironmentEnvFile,
        UpdateSecretData,
      },
    },
    entities::node::NodeKind,
  };

  let key = seeded_memory_key("wo-key", 131).await;
  let env =
    query::environment::create_environment(CreateEnvironment {
      parent: None,
      name: String::from("wo-env"),
      description: String::new(),
      encryption_key: Some(key.id.clone()),
    })
    .await
    .unwrap()
    .id;
  let fs = keyed_filesystem("wo-fs", &key.id).await;
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("wo-policy"),
    enabled: true,
    groups: Some(vec![String::from("wo")]),
    roles: None,
    capabilities: Some(vec![
      Capability::SecretCreate,
      Capability::SecretUpdate,
      Capability::FileCreate,
    ]),
    environments: scope(Some(vec![env.clone()])),
    filesystems: scope(Some(vec![fs.id.clone()])),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let writer =
    user_client("wo-user", false, vec![String::from("wo")]).await;
  let forbidden = StatusCode::FORBIDDEN;

  // Secrets: written, answered without the value.
  let created = CreateSecret {
    name: String::from("WO_SECRET"),
    environment: env.clone(),
    description: String::new(),
    data: Some(String::from("hidden")),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&write_args(writer.clone()))
  .await
  .unwrap();
  assert_eq!(created.data, None);
  let updated = UpdateSecretData {
    id: created.id.clone(),
    data: String::from("hidden-2"),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&write_args(writer.clone()))
  .await
  .unwrap();
  assert_eq!(updated.data, None);
  // The names: `secret:list` comes with the writes.
  let listed = ListSecrets {
    environments: vec![env.clone()],
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&read_args(writer.clone()))
  .await
  .unwrap();
  assert_eq!(listed.len(), 1);
  // Never the value, read or diffed.
  let err = GetSecret {
    id: created.id.clone(),
  }
  .resolve(&read_args(writer.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, forbidden);
  let err = UpdateEnvironmentEnvFile {
    environment: env.clone(),
    env_file: String::from("WO_SECRET=hidden-2\n"),
    delete_unlisted: false,
  }
  .resolve(&write_args(writer.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, forbidden);
  // The value landed all the same.
  let stored = crate::encryption::decrypt_secret(
    query::secret::get_secret(&created.id.0).await.unwrap(),
  )
  .await
  .unwrap();
  assert_eq!(stored.data.as_deref(), Some("hidden-2"));

  // Files: created, answered without the contents.
  let file = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("wo.txt"),
    kind: NodeKind::File,
    data: Some(String::from("contents")),
    ..Default::default()
  }
  .resolve(&write_args(writer.clone()))
  .await
  .unwrap();
  assert_eq!(file.data, None);
  let listed = ListNodes {
    filesystem: fs.id.clone(),
    parent: 1,
    terms: Vec::new(),
    limit: Some(0),
    page: None,
    sort_by: Default::default(),
    sort_desc: None,
  }
  .resolve(&read_args(writer.clone()))
  .await
  .unwrap();
  assert_eq!(listed.len(), 1);
  let err = GetNode {
    id: file.id.clone(),
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&read_args(writer.clone()))
  .await
  .unwrap_err();
  assert_eq!(err.status, forbidden);

  query::policy::delete_policy(policy.id).await.unwrap();
  purge_env(&env).await;
  purge_fs(&fs.id).await;
  purge_key(&key.id).await;
}
