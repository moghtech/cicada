use super::*;

/// The names of devices, onboarding keys and policies: labels,
/// stored trimmed, refused (400) when empty or over 255 bytes,
/// whoever writes them (an admin, or for a device the onboarding
/// periphery itself). And the group tags of users, devices,
/// policies and onboarding keys: stored trimmed, without empty or
/// repeated ones.
pub(super) async fn labels_suite() {
  use cicada_client::api::write::{
    CreateDevice, CreateOnboardingKey, UpdateDevice,
    UpdateOnboardingKey,
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  use crate::auth::middleware::Client;

  let admin =
    write_args(user_client("labels-admin", true, Vec::new()).await);

  // ==== names ====

  let device_body = |name: &str, key: &str| CreateDevice {
    name: String::from(name),
    public_keys: vec![test_public_key(key)],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  };
  let onboarding_body = |name: &str| CreateOnboardingKey {
    name: String::from(name),
    private_key: None,
    enabled: true,
    expires: 0,
    device_key_max_age_secs: 0,
    groups: None,
    cidr_whitelist: None,
    device_delete_after_disconnect_secs: 0,
    issuer_id: None,
    rule_id: None,
  };
  let policy_body = |name: &str| CreatePolicy {
    name: String::from(name),
    enabled: true,
    groups: None,
    roles: None,
    capabilities: None,
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  };
  let refused =
    [String::new(), String::from(" \t "), "n".repeat(256)];
  for name in &refused {
    let err = device_body(name, "labels-refused-pk")
      .resolve(&admin)
      .await
      .unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
    let err =
      onboarding_body(name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
    let err = policy_body(name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
  }
  // At most 255 bytes, trimmed first.
  let longest = "n".repeat(255);
  let device =
    device_body(&format!(" {longest} "), "labels-device-pk")
      .resolve(&admin)
      .await
      .unwrap();
  assert_eq!(device.name, longest);
  let onboarding = onboarding_body(" labels-onboarding ")
    .resolve(&admin)
    .await
    .unwrap()
    .created;
  assert_eq!(onboarding.name, "labels-onboarding");
  let policy = policy_body(" labels-policy ")
    .resolve(&admin)
    .await
    .unwrap();
  assert_eq!(policy.name, "labels-policy");
  // Renames follow the same rule.
  let rename_device = |name: &str| UpdateDevice {
    id: device.id.clone(),
    name: Some(String::from(name)),
    public_keys: None,
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  };
  let rename_onboarding = |name: &str| UpdateOnboardingKey {
    id: onboarding.id.clone(),
    name: Some(String::from(name)),
    public_key: None,
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    device_key_max_age_secs: None,
    device_delete_after_disconnect_secs: None,
    issuer_id: None,
    rule_id: None,
  };
  let rename_policy = |name: &str| UpdatePolicy {
    id: policy.id.clone(),
    name: Some(String::from(name)),
    enabled: None,
    groups: None,
    roles: None,
    capabilities: None,
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  };
  for name in &refused {
    let err = rename_device(name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
    let err =
      rename_onboarding(name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
    let err = rename_policy(name).resolve(&admin).await.unwrap_err();
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name:?}");
  }
  assert_eq!(
    rename_device(" labels-device ")
      .resolve(&admin)
      .await
      .unwrap()
      .name,
    "labels-device"
  );
  assert_eq!(
    rename_onboarding(" labels-onboarding-2 ")
      .resolve(&admin)
      .await
      .unwrap()
      .name,
    "labels-onboarding-2"
  );
  assert_eq!(
    rename_policy(" labels-policy-2 ")
      .resolve(&admin)
      .await
      .unwrap()
      .name,
    "labels-policy-2"
  );
  // A periphery onboarding names its device itself
  // (CICADA_DEVICE_NAME): the same rule.
  let onboarding_client =
    write_args(Client::OnboardingKey(onboarding.clone()));
  let err = device_body(" ", "labels-onboarded-pk")
    .resolve(&onboarding_client)
    .await
    .unwrap_err();
  assert_eq!(err.status, StatusCode::BAD_REQUEST);
  let onboarded =
    device_body(" labels-onboarded\n", "labels-onboarded-pk")
      .resolve(&onboarding_client)
      .await
      .unwrap();
  assert_eq!(onboarded.name, "labels-onboarded");

  // ==== groups ====

  // Policies apply by exact group overlap, so a group is stored
  // trimmed (`ops ` would silently miss the `ops` policy), empty
  // ones are dropped (`""` would match every other `""`), and so
  // are repeats, the first kept.
  let messy = || {
    vec![
      String::from(" labels-ops"),
      String::from("labels-ops"),
      String::new(),
      String::from("  "),
      String::from("labels-dev "),
      String::from("labels-ops "),
    ]
  };
  let clean =
    [String::from("labels-ops"), String::from("labels-dev")];
  let user = CreateUser {
    username: String::from("labels-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: Some(messy()),
    admin: None,
    cidr_whitelist: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(user.groups, clean);
  let user = UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled: None,
    groups: Some(messy()),
    admin: None,
    cidr_whitelist: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(user.groups, clean);
  let grouped = CreateDevice {
    groups: messy(),
    ..device_body("labels-grouped", "labels-grouped-pk")
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(grouped.groups, clean);
  let regrouped = UpdateDevice {
    id: grouped.id.clone(),
    name: None,
    public_keys: None,
    enabled: None,
    groups: Some(messy()),
    cidr_whitelist: None,
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(regrouped.groups, clean);
  let grouped_policy = CreatePolicy {
    groups: Some(messy()),
    ..policy_body("labels-grouped-policy")
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(grouped_policy.groups, clean);
  let regrouped = UpdatePolicy {
    id: grouped_policy.id.clone(),
    name: None,
    enabled: None,
    groups: Some(messy()),
    roles: None,
    capabilities: None,
    environments: None,
    filesystems: None,
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(regrouped.groups, clean);
  let grouped_onboarding = CreateOnboardingKey {
    groups: Some(messy()),
    ..onboarding_body("labels-grouped-onboarding")
  }
  .resolve(&admin)
  .await
  .unwrap()
  .created;
  assert_eq!(grouped_onboarding.groups, clean);
  let grouped_onboarding = UpdateOnboardingKey {
    id: grouped_onboarding.id.clone(),
    name: None,
    public_key: None,
    enabled: None,
    groups: Some(messy()),
    cidr_whitelist: None,
    device_key_max_age_secs: None,
    device_delete_after_disconnect_secs: None,
    issuer_id: None,
    rule_id: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(grouped_onboarding.groups, clean);
  // Which the devices it onboards get.
  let onboarded_grouped = device_body(
    "labels-onboarded-grouped",
    "labels-onboarded-grouped-pk",
  )
  .resolve(&write_args(Client::OnboardingKey(
    grouped_onboarding.clone(),
  )))
  .await
  .unwrap();
  assert_eq!(onboarded_grouped.groups, clean);

  // Cleanup (users stay, as everywhere).
  for device in
    [device.id, onboarded.id, grouped.id, onboarded_grouped.id]
  {
    query::device::delete_device(device.0).await.unwrap();
  }
  for key in [onboarding.id, grouped_onboarding.id] {
    query::onboarding_key::delete_onboarding_key(key.0)
      .await
      .unwrap();
  }
  for policy in [policy.id, grouped_policy.id] {
    query::policy::delete_policy(policy).await.unwrap();
  }

  // ==== node and secret names: no control character ====

  // A new node or secret name holding a control character is
  // refused (400), like a label: the errors naming the row reach
  // the text log raw. A row named before the rule keeps working:
  // read, exported, moved, deleted, and renamed away.
  {
    use cicada_client::api::{
      read::{GetEnvironmentEnvFile, GetNode},
      write::{
        CreateNode, CreateSecret, DeleteNode, DeleteSecret, MoveNode,
        UpdateNode, UpdateSecret,
      },
    };

    let refused = |result: mogh_error::Result<()>, case: &str| {
      let e = result.unwrap_err();
      assert_eq!(e.status, StatusCode::BAD_REQUEST, "{case}");
      let message = format!("{:#}", e.error);
      assert!(
        message.contains("control characters"),
        "{case}: {message}"
      );
      assert!(!message.contains("forged"), "{case}: {message}");
    };
    let fs = filesystem("labels-names-fs").await;
    let env = environment("labels-names-env").await;
    let other_env = environment("labels-names-other").await;
    let folder =
      node(&fs.id, 1, "labels-folder", NodeKind::Folder).await;

    let forged =
      "report\n2026-11-13T18:00:00Z  INFO WRITE REQUEST forged";
    for name in [forged, "a\u{1b}[31mb", "a\tb", "a\u{85}b"] {
      refused(
        CreateNode {
          filesystem: fs.id.clone(),
          parent: 1,
          name: String::from(name),
          kind: NodeKind::Folder,
          ..Default::default()
        }
        .resolve(&admin)
        .await
        .map(|_| ()),
        &format!("a node created as {name:?}"),
      );
      refused(
        UpdateNode {
          id: folder.id.clone(),
          name: Some(String::from(name)),
          ..Default::default()
        }
        .resolve(&admin)
        .await
        .map(|_| ()),
        &format!("a node renamed to {name:?}"),
      );
    }
    let secret_body = |name: &str| CreateSecret {
      checkpoint_retention: None,
      name: String::from(name),
      environment: env.clone(),
      description: String::new(),
      data: Some(String::from("value")),
      checkpoint_name: None,
      checkpoint_description: None,
    };
    let kept =
      secret_body("LABELS_KEPT").resolve(&admin).await.unwrap();
    // The line breaks keep the env syntax refusal, which says so.
    for name in ["A\u{1b}[31mB", "A\tB", "A\u{7f}B", "A\u{85}B"] {
      refused(
        secret_body(name).resolve(&admin).await.map(|_| ()),
        &format!("a secret created as {name:?}"),
      );
      refused(
        UpdateSecret {
          checkpoint_retention: None,
          clear_checkpoint_retention: None,
          id: kept.id.clone(),
          name: Some(String::from(name)),
          environment: None,
          description: None,
        }
        .resolve(&admin)
        .await
        .map(|_| ()),
        &format!("a secret renamed to {name:?}"),
      );
    }

    // Rows named before the rule (written behind the api here).
    let moved_node =
      node(&fs.id, 1, "moved\u{1b}[31m.txt", NodeKind::File).await;
    let renamed_node =
      node(&fs.id, 1, "renamed\t.txt", NodeKind::File).await;
    let legacy_secret = |name: &'static str, stored: &'static str| {
      let body = secret_body(name);
      let admin = &admin;
      async move {
        let secret = body.resolve(admin).await.unwrap();
        sqlx::query("UPDATE secrets SET name = $2 WHERE id = $1")
          .bind(crate::db::sql::id_uuid(&secret.id).unwrap())
          .bind(stored)
          .execute(crate::db::pool())
          .await
          .unwrap();
        secret
      }
    };
    let moved_secret =
      legacy_secret("LABELS_MOVED", "LABELS\u{1b}MOVED").await;
    let renamed_secret =
      legacy_secret("LABELS_RENAMED", "LABELS\tRENAMED").await;

    let read = GetNode {
      id: moved_node.id.clone(),
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(&read_args(admin.client.clone()))
    .await
    .unwrap();
    assert_eq!(read.name, "moved\u{1b}[31m.txt");
    let exported = GetEnvironmentEnvFile {
      environments: vec![String::from("labels-names-env")],
      local_only: true,
      keys: Vec::new(),
    }
    .resolve(&read_args(admin.client.clone()))
    .await
    .unwrap()
    .env_file;
    assert!(exported.contains("LABELS\u{1b}MOVED="), "{exported:?}");
    assert!(exported.contains("LABELS\tRENAMED="), "{exported:?}");

    let moved = MoveNode {
      id: moved_node.id.clone(),
      filesystem: None,
      parent: Some(folder.inode),
      interpolated: None,
      environments: Vec::new(),
    }
    .resolve(&admin)
    .await
    .unwrap();
    assert_eq!(moved.parent, folder.inode);
    let moved = UpdateSecret {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      id: moved_secret.id.clone(),
      name: None,
      environment: Some(other_env.clone()),
      description: None,
    }
    .resolve(&admin)
    .await
    .unwrap();
    assert_eq!(moved.name, "LABELS\u{1b}MOVED");
    // Their names re-sent unchanged with another edit: no rename,
    // not validated (D-C8), the edit applies.
    let back = UpdateNode {
      id: moved_node.id.clone(),
      name: Some(String::from("moved\u{1b}[31m.txt")),
      parent: Some(1),
      ..Default::default()
    }
    .resolve(&admin)
    .await
    .unwrap();
    assert_eq!(
      (back.name.as_str(), back.parent),
      ("moved\u{1b}[31m.txt", 1)
    );
    let back = UpdateSecret {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      id: moved_secret.id.clone(),
      name: Some(String::from("LABELS\u{1b}MOVED")),
      environment: Some(env.clone()),
      description: Some(String::from("re-sent")),
    }
    .resolve(&admin)
    .await
    .unwrap();
    assert_eq!(
      (
        back.name.as_str(),
        back.environment.0.as_str(),
        back.description.as_str()
      ),
      ("LABELS\u{1b}MOVED", env.0.as_str(), "re-sent")
    );
    let renamed = UpdateNode {
      id: renamed_node.id.clone(),
      name: Some(String::from("renamed.txt")),
      ..Default::default()
    }
    .resolve(&admin)
    .await
    .unwrap();
    assert_eq!(renamed.name, "renamed.txt");
    let renamed = UpdateSecret {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      id: renamed_secret.id.clone(),
      name: Some(String::from("LABELS_RENAMED")),
      environment: None,
      description: None,
    }
    .resolve(&admin)
    .await
    .unwrap();
    assert_eq!(renamed.name, "LABELS_RENAMED");
    DeleteNode {
      id: moved_node.id.clone(),
      move_children: None,
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(&admin)
    .await
    .unwrap();
    let archived = DeleteSecret {
      id: moved_secret.id.clone(),
    }
    .resolve(&admin)
    .await
    .unwrap();
    assert!(archived.archived.is_some());

    purge_fs(&fs.id).await;
    for env in [env, other_env] {
      purge_env(&env).await;
    }
  }

  // ==== environment and filesystem names: no control character ====

  // A new environment or filesystem name holding a control
  // character other than the line breaks (refused already, as
  // separators) is refused (400) too (D-C8). One named before the
  // rule keeps working: its name re-sent with another edit, and
  // renamed away.
  {
    use cicada_client::api::write::{
      CreateEnvironment, CreateFilesystem, UpdateEnvironment,
      UpdateFilesystem,
    };

    let refused = |result: mogh_error::Result<()>, case: &str| {
      let e = result.unwrap_err();
      assert_eq!(e.status, StatusCode::BAD_REQUEST, "{case}");
      let message = format!("{:#}", e.error);
      assert!(
        message.contains("control characters"),
        "{case}: {message}"
      );
    };
    let update_environment =
      |id: &EnvironmentId, name: &str| UpdateEnvironment {
        id: id.clone(),
        name: Some(String::from(name)),
        parent: None,
        description: None,
        encryption_key: None,
        checkpoint_retention: None,
        clear_checkpoint_retention: None,
      };
    let update_filesystem =
      |id: &cicada_client::entities::filesystem::FilesystemId,
       name: &str| UpdateFilesystem {
        id: id.clone(),
        name: Some(String::from(name)),
        checkpointing: None,
        interpolation: None,
        encryption_key: None,
        provider: None,
        repo: None,
        git_ref: None,
        subpath: None,
        source_environments: None,
        clear_source: None,
        checkpoint_retention: None,
        clear_checkpoint_retention: None,
      };
    let env = environment("labels-env-plain").await;
    let fs = filesystem("labels-fs-plain").await;
    for name in ["a\tb", "a\u{1b}[31mb", "a\u{7f}b", "a\u{85}b"] {
      refused(
        CreateEnvironment {
          name: String::from(name),
          parent: None,
          description: String::new(),
          encryption_key: None,
          checkpoint_retention: None,
        }
        .resolve(&admin)
        .await
        .map(|_| ()),
        &format!("an environment created as {name:?}"),
      );
      refused(
        update_environment(&env, name)
          .resolve(&admin)
          .await
          .map(|_| ()),
        &format!("an environment renamed to {name:?}"),
      );
      refused(
        CreateFilesystem {
          name: String::from(name),
          ..filesystem_body("unused")
        }
        .resolve(&admin)
        .await
        .map(|_| ()),
        &format!("a filesystem created as {name:?}"),
      );
      refused(
        update_filesystem(&fs.id, name)
          .resolve(&admin)
          .await
          .map(|_| ()),
        &format!("a filesystem renamed to {name:?}"),
      );
    }

    // Named before the rule (written behind the api here).
    let legacy_env = environment("labels\tlegacy-env").await;
    let legacy_fs = filesystem("labels\tlegacy-fs").await;
    let kept = UpdateEnvironment {
      description: Some(String::from("re-sent")),
      ..update_environment(&legacy_env, "labels\tlegacy-env")
    }
    .resolve(&admin)
    .await
    .unwrap();
    assert_eq!(
      (kept.name.as_str(), kept.description.as_str()),
      ("labels\tlegacy-env", "re-sent")
    );
    let kept = UpdateFilesystem {
      checkpoint_retention: Some(4),
      ..update_filesystem(&legacy_fs.id, "labels\tlegacy-fs")
    }
    .resolve(&admin)
    .await
    .unwrap();
    assert_eq!(
      (kept.name.as_str(), kept.checkpoint_retention),
      ("labels\tlegacy-fs", Some(4))
    );
    let renamed =
      update_environment(&legacy_env, "labels-legacy-env")
        .resolve(&admin)
        .await
        .unwrap();
    assert_eq!(renamed.name, "labels-legacy-env");
    let renamed =
      update_filesystem(&legacy_fs.id, "labels-legacy-fs")
        .resolve(&admin)
        .await
        .unwrap();
    assert_eq!(renamed.name, "labels-legacy-fs");

    for env in [env, legacy_env] {
      purge_env(&env).await;
    }
    for fs in [fs, legacy_fs] {
      purge_fs(&fs.id).await;
    }
  }
}
