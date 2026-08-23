//! Database integration tests.
//!
//! Run with a Postgres server available:
//! `DATABASE_URL=postgres://user:pass@localhost:5432/postgres cargo test -p cicada_core`
//!
//! `#[sqlx::test]` creates an isolated database per test. The query
//! layer uses a process-global pool, so all scenarios run
//! sequentially inside a single test.

use cicada_client::{
  api::write::{CreatePolicy, CreateUser, UpdatePolicy, UpdateUser},
  entities::{
    EncryptedData,
    checkpoint::CheckpointTarget,
    external_login::ExternalLoginKind,
    node::{NodeId, NodeKind},
    user::UserId,
  },
};
use sqlx::PgPool;

use crate::db::query;

fn encrypted_data(tag: &str) -> EncryptedData {
  EncryptedData {
    key: format!("{tag}-key"),
    key_nonce: format!("{tag}-key-nonce"),
    data: format!("{tag}-data"),
    data_nonce: format!("{tag}-data-nonce"),
  }
}

#[sqlx::test(migrator = "crate::db::MIGRATOR")]
async fn full_db_suite(pool: PgPool) {
  crate::db::set_pool(pool);

  users_suite().await;
  let encryption_key = encryption_keys_suite().await;
  let filesystem = nodes_suite().await;
  checkpoints_suite(&encryption_key).await;
  policies_suite(&filesystem).await;
  groups_suite().await;
}

async fn users_suite() {
  assert!(query::user::no_users_exist().await.unwrap());

  let user = query::user::create_user(CreateUser {
    username: String::from("alice"),
    password: Some(String::from("hashed-password")),
    avatar: None,
    enabled: true,
    groups: Some(vec![String::from("admins")]),
    admin: Some(true),
    super_admin: None,
  })
  .await
  .unwrap();
  assert_eq!(user.username, "alice");
  assert_eq!(user.groups, vec![String::from("admins")]);
  assert!(user.admin);
  assert!(!user.super_admin);
  assert!(!query::user::no_users_exist().await.unwrap());

  // Rename actually renames (regression: old code updated a
  // non-existent `name` field).
  let renamed = query::user::update_user_fields(
    user.id.0.clone(),
    query::user::UpdateUserFields {
      name: Some(String::from("alice2")),
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert_eq!(renamed.username, "alice2");
  assert!(renamed.updated_at > user.updated_at);

  let update = query::user::update_user(UpdateUser {
    id: user.id.clone(),
    username: Some(String::from("alice")),
    enabled: None,
    groups: None,
    admin: None,
    super_admin: None,
  })
  .await
  .unwrap();
  // None fields left untouched
  assert!(update.enabled);
  assert_eq!(update.groups, vec![String::from("admins")]);

  // External login sign up is transactional and linkable
  let external_user_id = query::user::sign_up_external_user(
    CreateUser {
      username: String::from("bob"),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: None,
      super_admin: None,
    },
    ExternalLoginKind::Github,
    String::from("github-id-1"),
  )
  .await
  .unwrap();
  let found = query::user::find_user_with_external_login(
    ExternalLoginKind::Github,
    String::from("github-id-1"),
  )
  .await
  .unwrap()
  .expect("external user should be findable");
  assert_eq!(found.id.0, external_user_id);
  let entity = query::user::get_user_entity(external_user_id.clone())
    .await
    .unwrap();
  assert_eq!(entity.external_logins.len(), 1);
  assert!(!entity.password);

  // Duplicate external id must fail without leaving an orphan user
  let count_before: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM users")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  query::user::sign_up_external_user(
    CreateUser {
      username: String::from("mallory"),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: None,
      super_admin: None,
    },
    ExternalLoginKind::Github,
    String::from("github-id-1"),
  )
  .await
  .expect_err("duplicate external id should fail");
  let count_after: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM users")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  assert_eq!(count_before, count_after, "no orphan user left behind");

  // Deleting the user cascades its external logins
  query::user::delete_user(UserId(external_user_id))
    .await
    .unwrap();
  let logins: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM external_logins")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  assert_eq!(logins, 0);
}

async fn encryption_keys_suite()
-> cicada_client::entities::encryption_key::EncryptionKeyRecord {
  query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      name: String::from("main-key"),
      kind:
        cicada_client::entities::encryption_key::EncryptionKeyKind::Memory,
      key: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
    },
  )
  .await
  .unwrap()
}

async fn nodes_suite()
-> cicada_client::entities::filesystem::FilesystemRecord {
  use cicada_client::api::write::CreateFilesystem;

  let fs = query::filesystem::create_filesystem(CreateFilesystem {
    name: String::from("main"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
  })
  .await
  .unwrap();
  let fs2 = query::filesystem::create_filesystem(CreateFilesystem {
    name: String::from("other"),
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
  })
  .await
  .unwrap();

  // Inode allocation starts at 2 under the root inode 1
  let folder =
    query::node::create_node(query::node::CreateNodeQuery {
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from("folder"),
      kind: NodeKind::Folder,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
    .await
    .unwrap();
  assert_eq!(folder.inode, 2);

  let file = query::node::create_node(query::node::CreateNodeQuery {
    filesystem: fs.id.clone(),
    parent: folder.inode,
    name: String::from("file.txt"),
    kind: NodeKind::File,
    perm: Some(0o644),
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  assert_eq!(file.inode, 3);
  assert_eq!(file.parent, folder.inode);

  // Duplicate name under the same parent is rejected
  query::node::create_node(query::node::CreateNodeQuery {
    filesystem: fs.id.clone(),
    parent: folder.inode,
    name: String::from("file.txt"),
    kind: NodeKind::File,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .expect_err("duplicate (filesystem, parent, name) should fail");

  // Path walk
  let by_path = query::node::find_node_with_path(
    cicada_client::api::read::FindNodeWithPath {
      filesystem: fs.id.clone(),
      path: std::path::PathBuf::from("/folder/file.txt"),
      interpolated: false,
      environments: Vec::new(),
    },
  )
  .await
  .unwrap();
  assert_eq!(by_path.id.0, file.id.0);

  // Children listing: folders before files, then by name
  let sub = query::node::create_node(query::node::CreateNodeQuery {
    filesystem: fs.id.clone(),
    parent: folder.inode,
    name: String::from("a-sub"),
    kind: NodeKind::Folder,
    perm: None,
    checkpointing: None,
    interpolation: None,
  })
  .await
  .unwrap();
  let children =
    query::node::list_child_nodes(fs.id.clone(), folder.inode)
      .await
      .unwrap();
  assert_eq!(
    children.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(),
    vec!["a-sub", "file.txt"],
  );

  // Cross-filesystem move re-homes the whole subtree with new inodes
  let moved =
    query::node::move_node(cicada_client::api::write::MoveNode {
      id: folder.id.clone(),
      filesystem: Some(fs2.id.clone()),
      parent: None,
      interpolated: None,
      environments: Vec::new(),
    })
    .await
    .unwrap();
  assert_eq!(moved.filesystem.0, fs2.id.0);
  assert_eq!(moved.parent, 1);
  // The move UPDATE sets no updated_at itself — the database
  // trigger must bump it (periphery surfaces it as mtime).
  assert!(moved.updated_at > folder.updated_at);
  let remaining: i64 = sqlx::query_scalar(
    "SELECT COUNT(*) FROM nodes WHERE filesystem = $1",
  )
  .bind(crate::db::sql::id_uuid(&fs.id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(remaining, 0, "all nodes moved out of source fs");
  let moved_children =
    query::node::list_child_nodes(fs2.id.clone(), moved.inode)
      .await
      .unwrap();
  assert_eq!(moved_children.len(), 2);
  for child in &moved_children {
    assert_eq!(child.parent, moved.inode);
  }
  // The moved sub-folder keeps its own child linkage intact
  let moved_sub =
    moved_children.iter().find(|c| c.name == "a-sub").unwrap();
  assert!(matches!(moved_sub.kind, NodeKind::Folder));

  // Recursive delete removes the subtree with no orphans
  let deleted =
    query::node::delete_node(NodeId(moved.id.0.clone()), None)
      .await
      .unwrap();
  assert_eq!(deleted.len(), 3);
  let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM nodes")
    .fetch_one(crate::db::pool())
    .await
    .unwrap();
  assert_eq!(left, 0, "no orphan nodes left");
  let _ = sub;

  fs
}

async fn checkpoints_suite(
  encryption_key: &cicada_client::entities::encryption_key::EncryptionKeyRecord,
) {
  let secret =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("db-password"),
      environment: String::from("base"),
      description: String::new(),
    })
    .await
    .unwrap();

  // Same name in another environment is fine...
  let prod =
    query::secret::create_secret(query::secret::CreateSecretQuery {
      name: String::from("db-password"),
      environment: String::from("prod"),
      description: String::new(),
    })
    .await
    .unwrap();
  // ...but not twice in the same environment
  query::secret::create_secret(query::secret::CreateSecretQuery {
    name: String::from("db-password"),
    environment: String::from("prod"),
    description: String::new(),
  })
  .await
  .expect_err("duplicate (name, environment) should fail");

  let matching = query::secret::list_secrets_matching(
    &[String::from("db-password")],
    &[String::from("base"), String::from("prod")],
  )
  .await
  .unwrap();
  assert_eq!(matching.len(), 2);
  let only_prod = query::secret::list_secrets_matching(
    &[String::from("db-password")],
    &[String::from("prod")],
  )
  .await
  .unwrap();
  assert_eq!(only_prod.len(), 1);
  assert_eq!(only_prod[0].id.0, prod.id.0);

  let environments =
    query::secret::list_environments().await.unwrap();
  assert_eq!(
    environments
      .iter()
      .map(|e| e.name.as_str())
      .collect::<Vec<_>>(),
    vec!["base", "prod"],
  );
  assert_eq!(
    query::secret::list_secrets(&[String::from("prod")])
      .await
      .unwrap()
      .len(),
    1
  );
  assert_eq!(
    query::secret::list_secrets(&[]).await.unwrap().len(),
    2
  );

  query::secret::delete_secret(prod.id.0.clone())
    .await
    .unwrap();

  // Data updates go through the shared encrypted_data_update helper
  let with_data = query::secret::update_secret_data(
    secret.id.clone(),
    encryption_key.id.clone(),
    encrypted_data("secret"),
  )
  .await
  .unwrap();
  let envelope = with_data.data.expect("secret data should be set");
  assert_eq!(envelope.key, "secret-key");
  assert_eq!(envelope.data_nonce, "secret-data-nonce");
  assert_eq!(
    with_data.encryption_key.as_ref().map(|k| k.0.as_str()),
    Some(encryption_key.id.0.as_str()),
  );
  assert!(with_data.updated_at > secret.updated_at);

  let checkpoint = query::checkpoint::create_checkpoint(
    query::checkpoint::CreateCheckpointQuery {
      target: CheckpointTarget::Secret(secret.id.clone()),
      name: Some(String::from("v1")),
      description: None,
      encryption_key: encryption_key.id.clone(),
      data: encrypted_data("checkpoint"),
    },
  )
  .await
  .unwrap();
  assert!(matches!(
    checkpoint.target,
    CheckpointTarget::Secret(ref id) if id.0 == secret.id.0
  ));

  let listed = query::checkpoint::list_checkpoints(
    CheckpointTarget::Secret(secret.id.clone()),
  )
  .await
  .unwrap();
  assert_eq!(listed.len(), 1);

  // Deleting the secret cascades its checkpoints
  query::secret::delete_secret(secret.id.0.clone())
    .await
    .unwrap();
  let count: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM checkpoints")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  assert_eq!(count, 0);
}

async fn policies_suite(
  filesystem: &cicada_client::entities::filesystem::FilesystemRecord,
) {
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("dev-access"),
    enabled: true,
    groups: Some(vec![String::from("devs")]),
    filesystems: Some(vec![filesystem.id.clone()]),
    environments: Some(vec![String::from("base")]),
    filesystem_write: true,
    secret_write: true,
  })
  .await
  .unwrap();
  assert_eq!(policy.groups.len(), 1);
  assert_eq!(policy.filesystems.len(), 1);
  assert_eq!(policy.environments, vec![String::from("base")]);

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
    environments: Some(vec![
      String::from("base"),
      String::from("prod"),
    ]),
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

async fn groups_suite() {
  // alice (admins) exists from users_suite; the dev-access
  // policy (devs) was deleted in policies_suite.
  let groups = query::group::list_groups().await.unwrap();
  let admins = groups
    .iter()
    .find(|g| g.name == "admins")
    .expect("admins group should exist");
  assert_eq!(admins.users.len(), 1);
  assert!(!groups.iter().any(|g| g.name == "devs"));
}
