use super::*;

pub(super) async fn policies_suite(
  filesystem: &cicada_client::entities::filesystem::FilesystemRecord,
) {
  let base_env = environment("base").await;
  let prod_env = environment("prod").await;
  let policy = query::policy::create_policy(CreatePolicy {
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
    api::write::{CreateFilesystem, UpdateFilesystem},
    entities::{
      device::DeviceRecord,
      filesystem_provider::{
        FilesystemProviderId, FilesystemProviderKind,
      },
    },
  };
  use mogh_error::StatusCode;

  use crate::{
    auth::middleware::Client,
    db::query::{
      filesystem::SourceChange, filesystem_provider as fp,
      filesystem_source as fs_source,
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
  });

  let create_fs = async |name: &str| {
    query::filesystem::create_filesystem(CreateFilesystem {
      name: String::from(name),
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
    })
    .await
    .unwrap()
  };
  let fs_a = create_fs("perm-fs-a").await;
  let fs_b = create_fs("perm-fs-b").await;
  let env_a = environment("perm-env-a").await;
  let env_b = environment("perm-env-b").await;

  let policy = query::policy::create_policy(CreatePolicy {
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
  grant(vec![env_a.clone()]).await.unwrap();
  for id in [tree_prod.id, tree.id] {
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
  let provider = fp::create_filesystem_provider(
    fp::CreateFilesystemProviderQuery {
      id: crate::db::sql::new_id(),
      name: String::from("perm-fp"),
      kind: FilesystemProviderKind::Git,
      endpoint: String::from("https://example.com"),
      poll_interval_secs: 300,
      token_path: None,
      encryption_key: None,
      credential: None,
    },
  )
  .await
  .unwrap();
  query::filesystem::update_filesystem(
    &UpdateFilesystem {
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
  let other_provider = FilesystemProviderId::from_u128(
    crate::db::sql::new_id().as_u128(),
  );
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
  fp::delete_filesystem_provider(provider.id.0.clone())
    .await
    .unwrap();
  fp::delete_filesystem_provider(provider.id.0).await.unwrap();
  for env in [env_a, env_b] {
    query::environment::delete_environment(env.clone())
      .await
      .unwrap();
    query::environment::delete_environment(env).await.unwrap();
  }
}
