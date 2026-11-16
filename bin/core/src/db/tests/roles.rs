use super::*;

/// Roles as entities: the built-in rows Core keeps at their
/// definitions (an edit stops it, a reset resumes it), custom roles
/// granted by id, role edits reaching every policy granting the
/// role under the subset rule, and the in-use delete refusal. A
/// policy write granting a role checks the role as an edit
/// committed meanwhile left it.
pub(super) async fn roles_suite() {
  use axum::http::StatusCode;
  use cicada_client::{
    api::{
      read::{GetRole, ListRoles},
      write::{
        BatchDeleteRoles, CreateRole, DeleteRole, ResetRole,
        UpdatePolicy, UpdateRole,
      },
    },
    entities::{
      capability::Capability,
      role::{BUILTIN_ROLES, RoleEntity, builtin_role},
    },
  };
  use mogh_resolver::Resolve as _;

  use crate::{
    db::query::role::{self as roles, RoleChange},
    permission::Access,
  };

  let admin = user_client("roles-admin", true, Vec::new()).await;
  let wargs = || write_args(admin.clone());
  let rargs = || read_args(admin.clone());
  let status = |result: mogh_error::Result<RoleEntity>| {
    result.map(|_| ()).map_err(|e| {
      crate::db::sql::conflict_on_unique_violation(e).status
    })
  };

  // ==== built-in rows ====

  // Every built-in role has its row, at its definition, in the
  // table's order ahead of any custom role.
  let listed = ListRoles {}.resolve(&rargs()).await.unwrap();
  for (row, builtin) in listed.iter().zip(BUILTIN_ROLES) {
    assert_eq!(row.name, builtin.name);
    assert!(row.builtin && row.auto_update, "{}", row.name);
    assert_eq!(row.capabilities, builtin.flattened(), "{}", row.name);
    assert_eq!(row.includes, builtin.includes, "{}", row.name);
    assert!(row.id.0.starts_with("role_"), "{}", row.id.0);
  }
  // Writing them again changes nothing.
  roles::sync_builtin_roles().await.unwrap();
  let reader = GetRole {
    id: cicada_client::entities::role::RoleId(String::from("reader")),
  }
  .resolve(&rargs())
  .await
  .unwrap();
  assert_eq!(
    reader.updated_at,
    listed
      .iter()
      .find(|role| role.name == "reader")
      .unwrap()
      .updated_at
  );
  // A built-in row the table does not define is a newer version's,
  // left by a downgrade within the compatibility level: the startup
  // write leaves it as it is, built in and granted by its name.
  sqlx::query(
    "INSERT INTO roles (id, name, description, capabilities,
       builtin, auto_update, created_at, updated_at)
     VALUES ($1, 'roles-newer', 'Newer.', ARRAY['secret:read'],
       TRUE, TRUE, now() - interval '1 day',
       now() - interval '1 day')",
  )
  .bind(crate::db::sql::new_id())
  .execute(crate::db::pool())
  .await
  .unwrap();
  let newer = roles::get_role("roles-newer").await.unwrap();
  roles::sync_builtin_roles().await.unwrap();
  let left = roles::get_role("roles-newer").await.unwrap();
  assert!(left.builtin && left.auto_update);
  assert_eq!(left.id.0, newer.id.0);
  assert_eq!(left.description, "Newer.");
  assert_eq!(left.capabilities, [Capability::SecretRead]);
  assert_eq!(left.updated_at, newer.updated_at);
  // This version has no definition to reset it to.
  let err = ResetRole {
    id: cicada_client::entities::role::RoleId(String::from(
      "roles-newer",
    )),
  }
  .resolve(&wargs())
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", err.error).contains("newer Cicada version"),
    "{:#}",
    err.error
  );
  // The upgrade back, to a version that defines it, still keeps it
  // at its definition.
  let definitions = || {
    BUILTIN_ROLES
      .iter()
      .map(|role| roles::BuiltinDefinition {
        name: role.name,
        description: role.description,
        capabilities: role.flattened(),
      })
      .collect::<Vec<_>>()
  };
  let mut upgraded = definitions();
  upgraded.push(roles::BuiltinDefinition {
    name: "roles-newer",
    description: "Newer, changed.",
    capabilities: &[Capability::SecretRead, Capability::SecretList],
  });
  roles::sync_roles(&upgraded, &[]).await.unwrap();
  let kept = roles::get_role("roles-newer").await.unwrap();
  assert!(kept.builtin && kept.auto_update);
  assert_eq!(kept.id.0, newer.id.0);
  assert_eq!(kept.description, "Newer, changed.");
  assert_eq!(
    kept.capabilities,
    [Capability::SecretList, Capability::SecretRead]
  );
  // A version that dropped or renamed it lists it as retired: its
  // row becomes a custom role with what it holds, which can then be
  // deleted.
  roles::sync_roles(&definitions(), &["roles-newer"])
    .await
    .unwrap();
  let retired = ListRoles {}
    .resolve(&rargs())
    .await
    .unwrap()
    .into_iter()
    .find(|role| role.name == "roles-newer")
    .unwrap();
  assert!(!retired.builtin && !retired.auto_update);
  assert_eq!(
    retired.capabilities,
    [Capability::SecretList, Capability::SecretRead]
  );
  roles::delete_role(retired.id).await.unwrap();
  // By id too, and an unknown reference is a 404.
  let by_id = GetRole {
    id: reader.id.clone(),
  }
  .resolve(&rargs())
  .await
  .unwrap();
  assert_eq!(by_id.name, "reader");
  let err = GetRole {
    id: cicada_client::entities::role::RoleId(String::from(
      "roles-no-such-role",
    )),
  }
  .resolve(&rargs())
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::NOT_FOUND);

  // An edited built-in role stays as edited across the startup
  // write, until it is reset. It keeps its name.
  let checkpoint_manager =
    builtin_role("checkpoint-manager").unwrap();
  let edited = UpdateRole {
    id: cicada_client::entities::role::RoleId(String::from(
      "checkpoint-manager",
    )),
    name: Some(String::from("checkpoint-manager")),
    description: Some(String::from("Edited.")),
    capabilities: Some(vec![
      Capability::EncryptionKeyWrap,
      Capability::EncryptionKeyList,
    ]),
  }
  .resolve(&wargs())
  .await
  .unwrap();
  assert!(edited.builtin && !edited.auto_update);
  assert!(edited.includes.is_empty());
  roles::sync_builtin_roles().await.unwrap();
  let kept = roles::get_role("checkpoint-manager").await.unwrap();
  assert_eq!(kept.description, "Edited.");
  assert_eq!(
    kept.capabilities,
    [Capability::EncryptionKeyList, Capability::EncryptionKeyWrap]
  );
  assert_eq!(
    status(
      UpdateRole {
        id: kept.id.clone(),
        name: Some(String::from("checkpoint-renamed")),
        description: None,
        capabilities: None,
      }
      .resolve(&wargs())
      .await
    ),
    Err(StatusCode::BAD_REQUEST),
    "a built-in role keeps its name"
  );
  assert_eq!(
    status(
      DeleteRole {
        id: kept.id.clone(),
      }
      .resolve(&wargs())
      .await
    ),
    Err(StatusCode::BAD_REQUEST),
    "a built-in role is never deleted"
  );
  // A write naming the built-in role is on the role's own trail,
  // which filters by id.
  crate::api::write::dispatch(
    crate::api::write::WriteRequest::UpdateRole(UpdateRole {
      id: cicada_client::entities::role::RoleId(String::from(
        "checkpoint-manager",
      )),
      name: None,
      description: Some(String::from("Edited again.")),
      capabilities: None,
    }),
    admin.clone(),
    TEST_IP,
    None,
    None,
    None,
    None,
  )
  .await
  .unwrap();
  let role_uuid = crate::db::sql::id_uuid(&kept.id).unwrap();
  let mut recorded = Vec::new();
  for _ in 0..250 {
    recorded = query::log::list_logs(
      query::log::LogFilters {
        targets: vec![role_uuid],
        target_kinds: vec![
          cicada_client::entities::log::LogTargetKind::Role,
        ],
        methods: vec![String::from("UpdateRole")],
        ..Default::default()
      },
      &[],
      Page::ALL,
      Default::default(),
    )
    .await
    .unwrap();
    if !recorded.is_empty() {
      break;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  assert_eq!(recorded.len(), 1, "{recorded:?}");
  let target = recorded[0].target.as_ref().expect("targets the role");
  assert_eq!(target.id.as_deref(), Some(kept.id.0.as_str()));
  assert_eq!(target.name.as_deref(), Some("checkpoint-manager"));
  // Dropped for the log suites, which count every row.
  sqlx::query("DELETE FROM logs WHERE method = 'UpdateRole'")
    .execute(crate::db::pool())
    .await
    .unwrap();
  let reset = ResetRole {
    id: kept.id.clone(),
  }
  .resolve(&wargs())
  .await
  .unwrap();
  assert!(reset.auto_update);
  assert_eq!(reset.description, checkpoint_manager.description);
  assert_eq!(reset.capabilities, checkpoint_manager.flattened());

  // ==== custom roles ====

  let created = CreateRole {
    name: String::from(" roles-release "),
    description: String::from("Release managers."),
    capabilities: vec![
      Capability::SecretUpdate,
      Capability::SecretRead,
      Capability::SecretRead,
    ],
  }
  .resolve(&wargs())
  .await
  .unwrap();
  assert_eq!(created.name, "roles-release");
  assert!(!created.builtin && !created.auto_update);
  assert_eq!(
    created.capabilities,
    [Capability::SecretRead, Capability::SecretUpdate]
  );
  // A built-in role's name, and a taken one, are refused.
  for (name, expected) in [
    ("writer", StatusCode::BAD_REQUEST),
    ("roles-release", StatusCode::CONFLICT),
  ] {
    let result = CreateRole {
      name: String::from(name),
      description: String::new(),
      capabilities: Vec::new(),
    }
    .resolve(&wargs())
    .await;
    assert_eq!(status(result), Err(expected), "{name}");
  }
  assert_eq!(
    status(
      UpdateRole {
        id: created.id.clone(),
        name: Some(String::from("reader")),
        description: None,
        capabilities: None,
      }
      .resolve(&wargs())
      .await
    ),
    Err(StatusCode::BAD_REQUEST),
    "a custom role takes no built-in role's name"
  );
  // A reset is for built-in roles alone.
  assert_eq!(
    status(
      ResetRole {
        id: created.id.clone(),
      }
      .resolve(&wargs())
      .await
    ),
    Err(StatusCode::BAD_REQUEST)
  );

  // ==== policies granting roles ====

  let env = environment("roles-env").await;
  let other_env = environment("roles-other-env").await;
  let policy = grant(
    "roles-policy",
    &["roles-group"],
    &["reader"],
    &[],
    &[&env],
    &[],
    &[],
    &[],
  )
  .await;
  // A custom role by id, read back as written next to the built-in
  // role's name, in the order given.
  let update_policy = |roles: Vec<String>| UpdatePolicy {
    id: policy.id.clone(),
    name: None,
    enabled: None,
    groups: None,
    roles: Some(roles),
    capabilities: None,
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: None,
    managed_groups: None,
  };
  let granted = update_policy(vec![
    created.id.0.clone(),
    String::from("reader"),
    created.id.0.to_uppercase().replacen("ROLE_", "role_", 1),
  ])
  .resolve(&wargs())
  .await
  .unwrap();
  assert_eq!(
    granted.roles,
    [created.id.0.clone(), String::from("reader")]
  );
  assert_eq!(granted.role_names, ["roles-release", "reader"]);
  assert!(
    granted
      .effective_capabilities
      .contains(&Capability::SecretUpdate)
  );
  // A built-in role by its id, an unknown id and an unknown name
  // are refused.
  for roles in [
    vec![reader.id.0.clone()],
    vec![cicada_client::entities::role::RoleId::from_u128(7).0],
    vec![String::from("roles-no-such-role")],
  ] {
    let err = update_policy(roles.clone())
      .resolve(&wargs())
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{roles:?}");
  }

  // A role edit reaches every policy granting it, and the members'
  // access with it.
  let member = user_client(
    "roles-member",
    false,
    vec![String::from("roles-group")],
  )
  .await;
  assert!(
    !Access::of(&member)
      .await
      .unwrap()
      .allows(Capability::SecretDelete, &env)
  );
  UpdateRole {
    id: created.id.clone(),
    name: Some(String::from("roles-release-managers")),
    description: None,
    capabilities: Some(vec![
      Capability::SecretRead,
      Capability::SecretUpdate,
      Capability::SecretDelete,
    ]),
  }
  .resolve(&wargs())
  .await
  .unwrap();
  let access = Access::of(&member).await.unwrap();
  assert!(access.allows(Capability::SecretDelete, &env));
  assert!(!access.allows(Capability::SecretDelete, &other_env));
  let role = roles::get_role(&created.id.0).await.unwrap();
  assert_eq!(role.name, "roles-release-managers");
  assert_eq!(role.policies.len(), 1);
  assert_eq!(role.policies[0].0, policy.id.0);

  // ==== the subset rule on role edits ====

  // A role editor holding the release capabilities on `env` alone:
  // it edits the role within them, never past them, and never on
  // another policy's scopes.
  grant(
    "roles-editors",
    &["roles-editor"],
    &[],
    &[
      Capability::RoleUpdate,
      Capability::PolicyUpdate,
      Capability::SecretRead,
      Capability::SecretUpdate,
      Capability::SecretDelete,
      Capability::SecretCreate,
    ],
    &[&env],
    &[],
    &[],
    &["roles-group"],
  )
  .await;
  let editor = user_client(
    "roles-editor-user",
    false,
    vec![String::from("roles-editor")],
  )
  .await;
  let edit = |capabilities: Vec<Capability>| UpdateRole {
    id: created.id.clone(),
    name: None,
    description: None,
    capabilities: Some(capabilities),
  };
  edit(vec![
    Capability::SecretRead,
    Capability::SecretUpdate,
    Capability::SecretDelete,
    Capability::SecretCreate,
  ])
  .resolve(&write_args(editor.clone()))
  .await
  .unwrap();
  let err =
    edit(vec![Capability::SecretRead, Capability::SecretPurge])
      .resolve(&write_args(editor.clone()))
      .await
      .unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  assert!(
    format!("{:#}", err.error).contains("roles-policy"),
    "names the policy: {:#}",
    err.error
  );
  // Narrowing adds nothing anywhere: fine.
  edit(vec![Capability::SecretRead])
    .resolve(&write_args(editor.clone()))
    .await
    .unwrap();
  // A second policy granting the role on another environment: a
  // widening within the editor's capabilities on `env` now reaches
  // past them, on the other policy's scope.
  let elsewhere = grant(
    "roles-elsewhere",
    &["roles-elsewhere-group"],
    &[&created.id.0],
    &[],
    &[&other_env],
    &[],
    &[],
    &[],
  )
  .await;
  let err =
    edit(vec![Capability::SecretRead, Capability::SecretUpdate])
      .resolve(&write_args(editor.clone()))
      .await
      .unwrap_err();
  // Refused on the other policy's reach first (its group is not
  // managed): an out of reach policy is named neither by its name
  // nor by its groups.
  let message = format!("{:#}", err.error);
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{message}");
  assert_eq!(
    message,
    "Through a policy granting this role: Permission denied: \
    outside your managed groups"
  );
  // So any edit of the role is refused, one adding nothing
  // included: a narrowing would strip that policy. Reached, the edit
  // goes through.
  let err = edit(vec![Capability::SecretRead])
    .resolve(&write_args(editor.clone()))
    .await
    .unwrap_err();
  let message = format!("{:#}", err.error);
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{message}");
  assert!(
    !message.contains("roles-elsewhere")
      && message.contains("outside your managed groups"),
    "names neither the policy nor its groups: {message}"
  );
  // Refused before the access change resolves the devices of the
  // policies granting the role: the editor's grants alone.
  let watcher = connected_device(
    "roles-elsewhere-watcher",
    &["roles-elsewhere-group"],
  )
  .await;
  let (result, resolutions) = counting_grant_resolutions(
    edit(vec![Capability::SecretRead])
      .resolve(&write_args(editor.clone())),
  )
  .await;
  assert_eq!(result.unwrap_err().status, StatusCode::FORBIDDEN);
  assert_eq!(resolutions, 1);
  crate::ws::registry::remove(&watcher);
  query::device::delete_device(watcher.device.id.0.clone())
    .await
    .unwrap();
  let reaching = grant(
    "roles-reaching",
    &["roles-editor"],
    &[],
    &[Capability::PolicyUpdate],
    &[],
    &[],
    &[],
    &["roles-elsewhere-group"],
  )
  .await;
  edit(vec![Capability::SecretRead])
    .resolve(&write_args(editor.clone()))
    .await
    .unwrap();
  query::policy::delete_policy(reaching.id).await.unwrap();

  // ==== deletes ====

  let err = DeleteRole {
    id: created.id.clone(),
  }
  .resolve(&wargs())
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  let message = format!("{:#}", err.error);
  assert!(
    message.contains("roles-policy")
      && message.contains("roles-elsewhere"),
    "{message}"
  );
  query::policy::delete_policy(elsewhere.id).await.unwrap();
  update_policy(vec![String::from("reader")])
    .resolve(&wargs())
    .await
    .unwrap();
  let unused = CreateRole {
    name: String::from("roles-unused"),
    description: String::new(),
    capabilities: Vec::new(),
  }
  .resolve(&wargs())
  .await
  .unwrap();
  let deleted = BatchDeleteRoles {
    ids: vec![unused.id.clone(), created.id.clone()],
  }
  .resolve(&wargs())
  .await
  .unwrap();
  assert_eq!(
    deleted.iter().map(|role| &role.id.0).collect::<Vec<_>>(),
    [&unused.id.0, &created.id.0]
  );
  assert_eq!(
    roles::get_role(&created.id.0).await.unwrap_err().status,
    StatusCode::NOT_FOUND
  );
  // A batch holding a built-in role deletes nothing.
  let spare = CreateRole {
    name: String::from("roles-spare"),
    description: String::new(),
    capabilities: Vec::new(),
  }
  .resolve(&wargs())
  .await
  .unwrap();
  let err = BatchDeleteRoles {
    ids: vec![spare.id.clone(), reader.id.clone()],
  }
  .resolve(&wargs())
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  roles::get_role(&spare.id.0).await.unwrap();

  // ==== a role edit racing a policy granting the role ====

  // The editor grants `spare` on its own environment while an edit
  // widens the role past the editor's capabilities: the grant
  // waits for the edit (its role reference's key share lock), then
  // sees the widened role and is refused.
  roles::update_role(
    &spare.id.0,
    RoleChange {
      capabilities: Some(vec![Capability::SecretRead]),
      ..Default::default()
    },
  )
  .await
  .unwrap();
  let result = changed_meanwhile(
    "SELECT 1 FROM roles WHERE id = $1 FOR UPDATE",
    "UPDATE roles SET capabilities = ARRAY['secret:purge', 'secret:read']
     WHERE id = $1",
    crate::db::sql::id_uuid(&spare.id).unwrap(),
    {
      let update =
        update_policy(vec![String::from("reader"), spare.id.0.clone()]);
      async move { update.resolve(&write_args(editor)).await }
    },
  )
  .await;
  let err = result.unwrap_err();
  assert_eq!(err.status, StatusCode::FORBIDDEN, "{:#}", err.error);
  assert_eq!(
    query::policy::get_policy(policy.id.0.clone())
      .await
      .unwrap()
      .roles,
    ["reader"]
  );

  // Clean up what the other suites may count.
  for name in ["roles-policy", "roles-editors"] {
    let policy =
      query::policy::get_policy(String::from(name)).await.unwrap();
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  roles::delete_role(spare.id).await.unwrap();
}
