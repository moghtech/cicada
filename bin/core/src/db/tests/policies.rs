use super::*;

pub(super) async fn policies_suite(
  filesystem: &cicada_client::entities::filesystem::FilesystemRecord,
) {
  let base_env = environment("base").await;
  let prod_env = environment("prod").await;
  let policy = query::policy::create_policy(CreatePolicy {
    encryption_keys: None,
    all_encryption_keys: false,
    all_filesystems: false,
    all_environments: false,
    name: String::from("dev-access"),
    enabled: true,
    groups: Some(vec![String::from("devs")]),
    filesystems: Some(vec![filesystem.id.clone()]),
    environments: Some(vec![base_env.clone()]),
    filesystem_write: true,
    secret_write: true,
  })
  .await
  .unwrap();
  assert_eq!(policy.groups.len(), 1);
  assert_eq!(policy.filesystems.len(), 1);
  assert_eq!(
    policy.environments.iter().map(|e| &e.0).collect::<Vec<_>>(),
    vec![&base_env.0]
  );
  // The grant lists come back with their names resolved, from
  // create as well as from reads.
  assert_eq!(policy.environment_names, vec!["base"]);
  assert_eq!(policy.filesystem_names, vec![filesystem.name.clone()]);

  let fetched = query::policy::get_policy(String::from("dev-access"))
    .await
    .unwrap();
  assert_eq!(fetched.filesystems.len(), 1);

  // A None filesystem list leaves the join table untouched
  let updated = query::policy::update_policy(UpdatePolicy {
    encryption_keys: None,
    all_encryption_keys: None,
    all_filesystems: None,
    all_environments: None,
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    filesystems: None,
    environments: Some(vec![base_env.clone(), prod_env.clone()]),
    filesystem_write: Some(false),
    secret_write: None,
  })
  .await
  .unwrap();
  assert!(updated.secret_write);
  assert_eq!(updated.filesystems.len(), 1);
  assert_eq!(updated.environments.len(), 2);
  // Names stay index aligned with the ids, ordered by name.
  assert_eq!(updated.environment_names, vec!["base", "prod"]);
  assert_eq!(
    updated
      .environments
      .iter()
      .map(|e| &e.0)
      .collect::<Vec<_>>(),
    vec![&base_env.0, &prod_env.0]
  );
  assert!(!updated.filesystem_write);

  let deleted = query::policy::delete_policy(policy.id.clone())
    .await
    .unwrap();
  assert_eq!(deleted.id.0, policy.id.0);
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
    permission::{
      client_interpolation, ensure_client_filesystem_permission,
      ensure_client_secret_permission, list_filesystems_for_client,
    },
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
    encryption_keys: None,
    all_encryption_keys: false,
    all_filesystems: false,
    all_environments: false,
    name: String::from("perm-policy"),
    enabled: true,
    groups: Some(vec![String::from("perm-devs")]),
    filesystems: Some(vec![fs_a.id.clone()]),
    environments: Some(vec![env_a.clone()]),
    filesystem_write: true,
    secret_write: false,
  })
  .await
  .unwrap();
  let set_policy = |enabled: Option<bool>,
                    secret_write: Option<bool>| {
    UpdatePolicy {
      encryption_keys: None,
      all_encryption_keys: None,
      all_filesystems: None,
      all_environments: None,
      id: policy.id.clone(),
      name: None,
      enabled,
      groups: None,
      filesystems: None,
      environments: None,
      filesystem_write: None,
      secret_write,
    }
  };

  // The granted filesystem: read and (filesystem_write) write,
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
  // secret_write on a granting policy.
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
  // Granting secret_write turns writes on.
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

  // all_filesystems / all_environments bypass the lists: the
  // ungranted filesystem and environment open up, the write flags
  // still gate writes, the scoped listing goes unscoped, and
  // unknown interpolation names resolve to nothing, as for admins.
  let set_all = |all_filesystems: Option<bool>,
                 all_environments: Option<bool>,
                 filesystem_write: Option<bool>| {
    UpdatePolicy {
      encryption_keys: None,
      all_encryption_keys: None,
      id: policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      filesystems: None,
      all_filesystems,
      environments: None,
      all_environments,
      filesystem_write,
      secret_write: None,
    }
  };
  query::policy::update_policy(set_all(
    Some(true),
    Some(true),
    Some(false),
  ))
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
  query::policy::update_policy(set_all(None, None, Some(true)))
    .await
    .unwrap();
  ensure_client_filesystem_permission(&device, fs_b.id.clone(), true)
    .await
    .unwrap();
  // secret_write is on since above: reads and writes everywhere.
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
  // The bypassed lists are kept, and switching the toggles off
  // restores the previous scope.
  let record = query::policy::get_policy(policy.id.0.clone())
    .await
    .unwrap();
  assert!(record.all_filesystems && record.all_environments);
  assert_eq!(
    record.filesystems.iter().map(|f| &f.0).collect::<Vec<_>>(),
    vec![&fs_a.id.0]
  );
  assert_eq!(
    record.environments.iter().map(|e| &e.0).collect::<Vec<_>>(),
    vec![&env_a.0]
  );
  query::policy::update_policy(set_all(
    Some(false),
    Some(false),
    None,
  ))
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
      encryption_keys: None,
      all_encryption_keys: None,
      id: policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      filesystems: None,
      all_filesystems: None,
      environments: Some(environments),
      all_environments: None,
      filesystem_write: None,
      secret_write: None,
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
            (environment.path, environment.read, environment.write)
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
    encryption_keys: None,
    all_encryption_keys: None,
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    filesystems: Some(vec![fs_a.id.clone(), fs_b.id.clone()]),
    all_filesystems: None,
    environments: None,
    all_environments: None,
    filesystem_write: None,
    secret_write: None,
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
      encryption_keys: None,
      all_encryption_keys: false,
      name: String::from(name),
      enabled: true,
      groups: Some(vec![String::from("wflag-group")]),
      filesystems: Some(vec![granted.id.clone()]),
      all_filesystems: false,
      environments: None,
      all_environments: false,
      filesystem_write,
      secret_write: false,
    })
    .await
    .unwrap();
  }
  // The flags of the two filesystems among `records`, (read only,
  // writable); None when one is not listed.
  let flags = |records: Vec<&FilesystemRecord>| {
    let flag = |id: &FilesystemId| {
      records.iter().find(|r| r.id == *id).map(|r| r.write)
    };
    (flag(&read_only.id), flag(&writable.id))
  };

  // By id.
  let get = async |client: &Client, id: &FilesystemId| {
    GetFilesystem { id: id.0.clone() }
      .resolve(&read_args(client.clone()))
      .await
      .unwrap()
      .write
  };
  assert!(!get(&member, &read_only.id).await);
  assert!(get(&member, &writable.id).await);
  // By name too.
  assert!(
    !GetFilesystem {
      id: String::from("wflag-read")
    }
    .resolve(&read_args(member.clone()))
    .await
    .unwrap()
    .write
  );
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

  // The writer's own writes answer the flag set.
  let updated = UpdateFilesystem {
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
  }
  .resolve(&write_args(member.clone()))
  .await
  .unwrap();
  assert!(updated.write);
  let archived = DeleteFilesystem {
    id: writable.id.clone(),
  }
  .resolve(&write_args(member.clone()))
  .await
  .unwrap();
  assert!(archived.archived.is_some() && archived.write);
  DeleteFilesystem {
    id: read_only.id.clone(),
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();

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

  let restored = RestoreFilesystem {
    id: writable.id.clone(),
  }
  .resolve(&write_args(member.clone()))
  .await
  .unwrap();
  assert!(restored.archived.is_none() && restored.write);
  RestoreFilesystem {
    id: read_only.id.clone(),
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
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
      ImpliedGroupAccess, client_grants_with, client_interpolation,
      client_secret_access, ensure_client_filesystem_permission,
      ensure_client_secret_permission, grants_of,
      list_filesystems_for_client, readable_environment,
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
      .map(|f| (f.id.0.as_str(), f.write))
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
      .map(|e| (e.path.as_str(), e.read, e.write))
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
    encryption_keys: None,
    all_encryption_keys: false,
    name: String::from("implied-archive-grant"),
    enabled: true,
    groups: Some(vec![String::from("imp-archive-grant")]),
    filesystems: None,
    all_filesystems: false,
    environments: Some(vec![prod.clone()]),
    all_environments: false,
    filesystem_write: false,
    secret_write: false,
  })
  .await
  .unwrap();
  let by_id = async |client: &Client| {
    let access = client_secret_access(client).await.unwrap();
    readable_environment(&access, &prod.0)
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
    encryption_keys: None,
    all_encryption_keys: false,
    name: String::from("implied-writers"),
    enabled: true,
    groups: Some(vec![String::from("imp-app")]),
    filesystems: Some(vec![fs.id.clone()]),
    all_filesystems: false,
    environments: Some(vec![env.clone()]),
    all_environments: false,
    filesystem_write: true,
    secret_write: true,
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
  let on = grants_of(&groups, true).await.unwrap();
  assert!(on.secret_access().can_read(&env));
  assert!(on.filesystem_access().can_read(&fs.id));
  let off = grants_of(&groups, false).await.unwrap();
  assert!(!off.secret_access().can_read(&env));
  assert!(!off.filesystem_access().can_read(&fs.id));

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
    assert_eq!(grants.secret_access().can_read(&env), expected);
    assert_eq!(grants.filesystem_access().can_read(&fs.id), expected);
  }

  for id in [&prod, &env, &other_env] {
    purge_env(id).await;
  }
  purge_fs(&fs.id).await;
  purge_fs(&other_fs.id).await;
}

/// The user side of the WrapKey / UnwrapKey grant
/// ([crate::permission::client_kms_access]): a flagged key serves
/// admins, the users a policy grants it (by list, or every key with
/// `all_encryption_keys`) and the members of a group of its name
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

  let super_admin = super_admin_client("kms-grant-super").await;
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
    filesystems: None,
    all_filesystems: false,
    environments: None,
    all_environments: false,
    filesystem_write: false,
    secret_write: false,
    // A repeated id is stored once.
    encryption_keys: Some(vec![kek.id.clone(), kek.id.clone()]),
    all_encryption_keys: false,
  })
  .await
  .unwrap();
  assert_eq!(
    policy
      .encryption_keys
      .iter()
      .map(|k| &k.0)
      .collect::<Vec<_>>(),
    vec![&kek.id.0]
  );
  assert_eq!(policy.encryption_key_names, vec!["kms-grant-kek"]);
  assert!(!policy.all_encryption_keys);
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
                encryption_keys: Option<Vec<EncryptionKeyId>>,
                all: Option<bool>| UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled,
    groups: None,
    filesystems: None,
    all_filesystems: None,
    environments: None,
    all_environments: None,
    filesystem_write: None,
    secret_write: None,
    encryption_keys,
    all_encryption_keys: all,
  };
  let widened = query::policy::update_policy(update(
    None,
    Some(vec![unflagged.id.clone(), kek.id.clone()]),
    None,
  ))
  .await
  .unwrap();
  // Names ordered, index aligned with the ids.
  assert_eq!(
    widened.encryption_key_names,
    vec!["kms-grant-kek", "kms-grant-unflagged"]
  );
  assert_eq!(
    widened
      .encryption_keys
      .iter()
      .map(|k| &k.0)
      .collect::<Vec<_>>(),
    vec![&kek.id.0, &unflagged.id.0]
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
  .kms_access();
  assert!(on.can_use(&other.id) && !on.can_use(&kek.id));
  let off = client_grants_with(
    &namesake,
    ImpliedGroupAccess {
      users: false,
      devices: true,
    },
  )
  .await
  .unwrap()
  .kms_access();
  assert!(!off.can_use(&other.id));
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

  // `all_encryption_keys`: every key, current and future, the list
  // kept for when it goes back off; the user is unscoped meanwhile
  // (a missing key is its 404).
  let all =
    query::policy::update_policy(update(None, None, Some(true)))
      .await
      .unwrap();
  assert!(all.all_encryption_keys);
  assert_eq!(all.encryption_keys.len(), 2);
  wrap(&granted, "kms-grant-other").await.unwrap();
  assert_eq!(
    status(wrap(&granted, "kms-grant-missing").await),
    Some(StatusCode::NOT_FOUND)
  );
  assert_eq!(
    status(wrap(&stranger, "kms-grant-other").await),
    denied
  );
  let narrowed =
    query::policy::update_policy(update(None, None, Some(false)))
      .await
      .unwrap();
  assert!(!narrowed.all_encryption_keys);
  assert_eq!(narrowed.encryption_keys.len(), 2);
  assert_eq!(status(wrap(&granted, "kms-grant-other").await), denied);

  // A disabled policy grants nothing.
  query::policy::update_policy(update(Some(false), None, None))
    .await
    .unwrap();
  assert_eq!(status(wrap(&granted, "kms-grant-kek").await), denied);
  query::policy::update_policy(update(Some(true), None, None))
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
    purged
      .encryption_keys
      .iter()
      .map(|k| &k.0)
      .collect::<Vec<_>>(),
    vec![&unflagged.id.0]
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
