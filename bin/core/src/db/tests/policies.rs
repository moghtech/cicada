use super::*;

pub(super) async fn policies_suite(
  filesystem: &cicada_client::entities::filesystem::FilesystemRecord,
) {
  let base_env = environment("base").await;
  let prod_env = environment("prod").await;
  let policy = query::policy::create_policy(CreatePolicy {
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

  let fetched = query::policy::get_policy(String::from("dev-access"))
    .await
    .unwrap();
  assert_eq!(fetched.filesystems.len(), 1);

  // A None filesystem list leaves the join table untouched
  let updated = query::policy::update_policy(UpdatePolicy {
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
    api::write::CreateFilesystem, entities::device::DeviceRecord,
  };
  use mogh_error::StatusCode;

  use crate::{
    auth::middleware::Client,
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
    public_key: String::new(),
    enabled: true,
    groups: vec![String::from("perm-devs")],
    connected: false,
    periphery_version: None,
    mounts: Vec::new(),
    last_seen_at: None,
    created_at: chrono::Utc::now(),
    updated_at: chrono::Utc::now(),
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
  for env in [env_a, env_b] {
    query::environment::delete_environment(env.clone())
      .await
      .unwrap();
    query::environment::delete_environment(env).await.unwrap();
  }
}
