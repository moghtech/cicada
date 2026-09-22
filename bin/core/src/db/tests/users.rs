use super::*;

pub(super) async fn users_suite() {
  assert!(query::user::no_users_exist().await.unwrap());

  let user = query::user::create_user(CreateUser {
    username: String::from("alice"),
    password: Some(String::from("hashed-password")),
    avatar: None,
    enabled: true,
    groups: Some(vec![String::from("admins")]),
    admin: Some(true),
    super_admin: None,
    cidr_whitelist: None,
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
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  // None fields left untouched
  assert!(update.enabled);
  assert_eq!(update.groups, vec![String::from("admins")]);

  // External login sign up is transactional and linkable. (The
  // `no_users_exist` the body is handed is the count taken inside
  // the insert's transaction; users exist by now, so it is false.)
  let external_user_id = query::user::sign_up_user(
    |no_users_exist| {
      assert!(!no_users_exist);
      CreateUser {
        username: String::from("bob"),
        password: None,
        avatar: None,
        enabled: true,
        groups: None,
        admin: None,
        super_admin: None,
        cidr_whitelist: None,
      }
    },
    Some(query::user::ExternalLoginLink {
      provider_id: String::from("github"),
      kind: ExternalLoginKind::Github,
      external_id: String::from("github-id-1"),
      report: Default::default(),
    }),
  )
  .await
  .unwrap();
  let found = query::user::find_user_with_external_login(
    String::from("github"),
    String::from("github-id-1"),
  )
  .await
  .unwrap()
  .expect("external user should be findable");
  assert_eq!(found.id.0, external_user_id);
  // External ids are only unique per provider: the same id issued
  // by another provider must not find (log in as) the user.
  assert!(
    query::user::find_user_with_external_login(
      String::from("another-provider"),
      String::from("github-id-1"),
    )
    .await
    .unwrap()
    .is_none()
  );
  let entity = query::user::get_user_entity(external_user_id.clone())
    .await
    .unwrap();
  assert_eq!(entity.external_logins.len(), 1);
  assert!(!entity.password);

  // Duplicate external id (at the same provider) must fail without
  // leaving an orphan user
  let count_before: i64 =
    sqlx::query_scalar("SELECT COUNT(*) FROM users")
      .fetch_one(crate::db::pool())
      .await
      .unwrap();
  query::user::sign_up_user(
    |_| CreateUser {
      username: String::from("mallory"),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: None,
      super_admin: None,
      cidr_whitelist: None,
    },
    Some(query::user::ExternalLoginLink {
      provider_id: String::from("github"),
      kind: ExternalLoginKind::Github,
      external_id: String::from("github-id-1"),
      report: Default::default(),
    }),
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

pub(super) async fn groups_suite() {
  // alice (admins) exists from users_suite; the dev-access
  // policy (devs) was deleted in policies_suite.
  let groups =
    query::group::list_groups(&[], Page::ALL).await.unwrap();
  let admins = groups
    .iter()
    .find(|g| g.name == "admins")
    .expect("admins group should exist");
  assert_eq!(admins.users.len(), 1);
  assert!(!groups.iter().any(|g| g.name == "devs"));
}
