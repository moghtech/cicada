use super::*;

/// Workload identity: stored trusted issuers round trip as the auth
/// server sent them, and each of their rules keeps one user, whom
/// the rule alone defines — created enabled and never a super
/// admin, groups / admin flag applied on every exchange and not
/// editable, without any credential of its own (by CHECK), and
/// gone with the rule, the issuer, or (for the Core config's) the
/// next start.
pub(super) async fn workload_identity_suite() {
  use mogh_auth_client::config::{
    TrustedIssuer, TrustedIssuerKeys, WorkloadClaim, WorkloadRule,
  };
  use mogh_auth_server::{AuthImpl as _, user::AuthUserImpl as _};
  use mogh_resolver::Resolve as _;

  use crate::{
    auth::trusted_issuer as ti,
    db::query::user::{
      WorkloadUser, find_workload_user, get_or_create_workload_user,
      prune_workload_users,
    },
  };

  fn rule(id: &str, name: &str, groups: &[&str]) -> WorkloadRule {
    WorkloadRule {
      id: String::from(id),
      name: String::from(name),
      enabled: true,
      claims: vec![WorkloadClaim {
        claim: String::from("repository_id"),
        pattern: String::from("1234"),
      }],
      groups: groups.iter().map(|group| group.to_string()).collect(),
      admin: false,
      token_ttl_secs: 900,
    }
  }
  fn issuer(id: &str, rules: Vec<WorkloadRule>) -> TrustedIssuer {
    TrustedIssuer {
      id: String::from(id),
      name: format!("Issuer {id}"),
      enabled: true,
      issuer: String::from(
        "https://token.actions.githubusercontent.com",
      ),
      keys: TrustedIssuerKeys::JwksUri(String::from(
        "https://token.actions.githubusercontent.com/.well-known/jwks",
      )),
      audiences: vec![String::from("https://cicada.example.com")],
      max_token_age_secs: 300,
      rules,
    }
  }
  fn workload(
    issuer_id: &str,
    rule: &WorkloadRule,
    subject: &str,
  ) -> WorkloadUser {
    WorkloadUser {
      issuer_id: String::from(issuer_id),
      rule_id: rule.id.clone(),
      rule_name: rule.name.clone(),
      groups: rule.groups.clone(),
      admin: rule.admin,
      subject: String::from(subject),
    }
  }

  // ==== issuers ====

  let deploy =
    rule("wlRuleDeploy0001", "Deploy Prod", &["deployers"]);
  let plan = rule("wlRulePlan000001", "Plan", &["readers"]);
  let github =
    issuer("wlIssuerGithub01", vec![deploy.clone(), plan.clone()]);
  ti::create_issuer(github.clone()).await.unwrap();
  let cluster = issuer(
    "wlIssuerCluster1",
    vec![rule("wlRuleDeploy0002", "Deploy Prod", &["cluster"])],
  );
  ti::create_issuer(cluster.clone()).await.unwrap();

  // Stored as the auth server sent them, listed in creation order.
  assert_eq!(
    ti::list_issuers().await.unwrap(),
    [github.clone(), cluster.clone()]
  );
  let err = ti::create_issuer(github.clone()).await.unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::CONFLICT);
  for err in [
    ti::update_issuer(issuer("unknown", Vec::new())).await,
    ti::delete_issuer(String::from("unknown"))
      .await
      .map(|(id, _)| id),
  ] {
    assert_eq!(
      err.unwrap_err().status,
      mogh_error::StatusCode::NOT_FOUND
    );
  }

  // Urls carrying credentials (URL userinfo) are refused (400) by
  // the hooks too, whatever the auth server let through: the issuer
  // and a JWKS url, on create and update. Nothing is stored, and the
  // refusal never echoes the credential.
  let with_credentials = |mut issuer: TrustedIssuer, field: &str| {
    match field {
      "issuer" => {
        issuer.issuer =
          String::from("https://ci:hunter2@token.example.com")
      }
      _ => {
        issuer.keys = TrustedIssuerKeys::JwksUri(String::from(
          "http://ci:hunter2@token.example.com/jwks",
        ))
      }
    }
    issuer
  };
  let refused = |err: mogh_error::Error, field: &str| {
    assert_eq!(err.status, mogh_error::StatusCode::BAD_REQUEST);
    let message = format!("{:#}", err.error);
    assert!(message.contains(&format!("'{field}'")), "{message}");
    assert!(!message.contains("hunter2"), "{message}");
  };
  for field in ["issuer", "keys"] {
    let err = ti::create_issuer(with_credentials(
      issuer("wlIssuerCreds001", Vec::new()),
      field,
    ))
    .await
    .unwrap_err();
    refused(err, field);
    // Through the auth server's hook as well.
    let err = crate::auth::CicadaAuthImpl
      .create_trusted_issuer(with_credentials(
        issuer("wlIssuerCreds001", Vec::new()),
        field,
      ))
      .await
      .unwrap_err();
    refused(err, field);
    let err =
      ti::update_issuer(with_credentials(github.clone(), field))
        .await
        .unwrap_err();
    refused(err, field);
    let err = crate::auth::CicadaAuthImpl
      .update_trusted_issuer(with_credentials(github.clone(), field))
      .await
      .unwrap_err();
    refused(err, field);
  }
  // A username alone is a credential too.
  let mut username_only = issuer("wlIssuerCreds001", Vec::new());
  username_only.keys = TrustedIssuerKeys::JwksUri(String::from(
    "https://ci@token.example.com/jwks",
  ));
  refused(
    ti::create_issuer(username_only).await.unwrap_err(),
    "keys",
  );
  assert_eq!(
    ti::list_issuers().await.unwrap(),
    [github.clone(), cluster.clone()]
  );
  assert!(
    query::trusted_issuer::find_trusted_issuer_id("wlIssuerCreds001")
      .await
      .unwrap()
      .is_none()
  );
  // An `@` outside the authority is no credential, and a static
  // key set is json.
  let mut at_in_path = issuer("wlIssuerCreds002", Vec::new());
  at_in_path.keys = TrustedIssuerKeys::JwksUri(String::from(
    "https://token.example.com/keys/ci@example.com",
  ));
  ti::create_issuer(at_in_path).await.unwrap();
  ti::delete_issuer(String::from("wlIssuerCreds002"))
    .await
    .unwrap();

  // ==== the user of a rule ====

  // Created on first use: enabled whatever `enable_new_users`
  // says, with the rule's groups, and never a super admin.
  let user = get_or_create_workload_user(workload(
    &github.id,
    &deploy,
    "repo:org/app:ref:refs/heads/main",
  ))
  .await
  .map(|(user, _)| user)
  .unwrap();
  assert_eq!(user.username, "workload-deploy-prod");
  assert!(user.enabled);
  assert!(!user.admin && !user.super_admin);
  assert_eq!(user.groups, ["deployers"]);
  assert!(user.password.is_empty());
  let identity = user.workload.clone().unwrap();
  assert_eq!(identity.issuer_id, github.id);
  assert_eq!(identity.rule_id, deploy.id);
  assert_eq!(
    identity.last_subject,
    "repo:org/app:ref:refs/heads/main"
  );
  let auth_user = crate::auth::AuthUser::from(user.clone());
  assert!(auth_user.is_workload());
  assert!(!auth_user.is_admin());

  // The same exchange again finds it, and writes nothing.
  let again = get_or_create_workload_user(workload(
    &github.id,
    &deploy,
    "repo:org/app:ref:refs/heads/main",
  ))
  .await
  .map(|(user, _)| user)
  .unwrap();
  assert_eq!(again.id.0, user.id.0);
  assert_eq!(again.updated_at, user.updated_at);

  // Which workload used it last is telemetry, not a change of the
  // user: recorded without touching `updated_at`.
  let moved_on = get_or_create_workload_user(workload(
    &github.id,
    &deploy,
    "repo:org/app:ref:refs/heads/release",
  ))
  .await
  .map(|(user, _)| user)
  .unwrap();
  assert_eq!(
    moved_on.workload.as_ref().unwrap().last_subject,
    "repo:org/app:ref:refs/heads/release"
  );
  assert_eq!(moved_on.updated_at, user.updated_at);

  // `enabled` is the admin's switch: a disabled user is refused
  // (rather than handed a token every request rejects), and left
  // exactly as it is.
  let disable = |enabled| UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled: Some(enabled),
    groups: None,
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  };
  let disabled =
    query::user::update_user(disable(false)).await.unwrap();
  let mut promoted = deploy.clone();
  promoted.admin = true;
  promoted.groups =
    vec![String::from("deployers"), String::from("deployers")];
  let err = get_or_create_workload_user(workload(
    &github.id,
    &promoted,
    "repo:org/app:ref:refs/tags/v1",
  ))
  .await
  .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);
  let untouched = query::user::get_user(&user.id.0).await.unwrap();
  assert!(!untouched.admin);
  assert_eq!(untouched.updated_at, disabled.updated_at);
  assert_eq!(
    untouched.workload.unwrap().last_subject,
    "repo:org/app:ref:refs/heads/release"
  );
  query::user::update_user(disable(true)).await.unwrap();

  // The rule is the full definition: a changed rule (and whatever
  // happened to the row in between) is applied on the next
  // exchange.
  sqlx::query("UPDATE users SET groups = '{sneaky}' WHERE id = $1")
    .bind(crate::db::sql::id_uuid(&user.id).unwrap())
    .execute(crate::db::pool())
    .await
    .unwrap();
  let synced = get_or_create_workload_user(workload(
    &github.id,
    &promoted,
    "repo:org/app:ref:refs/tags/v1",
  ))
  .await
  .map(|(user, _)| user)
  .unwrap();
  assert_eq!(synced.id.0, user.id.0);
  assert_eq!(synced.groups, ["deployers"]);
  assert!(synced.admin && !synced.super_admin);
  assert!(synced.enabled);
  assert_eq!(
    synced.workload.unwrap().last_subject,
    "repo:org/app:ref:refs/tags/v1"
  );

  // A rule edited on its issuer reaches the user right away, not
  // on its next exchange: the tokens it already holds must not
  // keep an admin flag or a group the rule lost...
  let mut edited = github.clone();
  edited.rules[0].admin = false;
  edited.rules[0].groups = vec![String::from("readers")];
  ti::update_issuer(edited.clone()).await.unwrap();
  let reached = query::user::get_user(&user.id.0).await.unwrap();
  assert!(!reached.admin);
  assert_eq!(reached.groups, ["readers"]);
  // ...and a disabled rule (or issuer) grants nothing at all: the
  // way to stop a compromised workload, whose user would never
  // come back for another exchange to be stripped by.
  edited.rules[0].admin = true;
  edited.rules[0].enabled = false;
  ti::update_issuer(edited.clone()).await.unwrap();
  let stripped = query::user::get_user(&user.id.0).await.unwrap();
  assert!(!stripped.admin && stripped.groups.is_empty());
  edited.rules[0].enabled = true;
  edited.enabled = false;
  ti::update_issuer(edited).await.unwrap();
  let stripped = query::user::get_user(&user.id.0).await.unwrap();
  assert!(!stripped.admin && stripped.groups.is_empty());
  // The Core config's rules are applied the same way at startup.
  let changed = crate::db::query::user::apply_workload_rules(
    crate::db::pool(),
    &github.id,
    &crate::db::query::trusted_issuer::rule_grants(&github),
  )
  .await
  .unwrap();
  assert_eq!(changed, 1);
  assert_eq!(
    query::user::get_user(&user.id.0).await.unwrap().groups,
    ["deployers"]
  );
  ti::update_issuer(github.clone()).await.unwrap();

  // Another issuer's rule of the same name is another user.
  let cluster_user = get_or_create_workload_user(workload(
    &cluster.id,
    &cluster.rules[0],
    "system:serviceaccount:ci:deployer",
  ))
  .await
  .map(|(user, _)| user)
  .unwrap();
  assert_ne!(cluster_user.id.0, user.id.0);
  assert_eq!(
    cluster_user.username,
    "workload-deploy-prod-wlruledeploy0002"
  );
  // Two first exchanges of a rule at once share the user.
  let (a, b) = tokio::join!(
    get_or_create_workload_user(workload(&github.id, &plan, "a")),
    get_or_create_workload_user(workload(&github.id, &plan, "b")),
  );
  let (a, b) = (a.unwrap(), b.unwrap());
  assert_eq!(a.0.id.0, b.0.id.0);
  // Exactly one of them created it.
  assert!(a.1 != b.1);
  // Names are made to fit the username rules.
  let odd =
    rule("wl_odd_rule", &"Ünïcode / Spaces! ".repeat(12), &[]);
  let odd_user =
    get_or_create_workload_user(workload("static-ci", &odd, ""))
      .await
      .map(|(user, _)| user)
      .unwrap();
  assert!(
    odd_user.username.starts_with("workload--n-code---spaces-")
  );
  assert!(odd_user.username.len() <= 100);
  crate::auth::CicadaAuthImpl
    .validate_username(&odd_user.username)
    .unwrap();

  // ==== guards ====

  // Its access is the rule's: not editable on the user...
  let admin =
    user_client("workload-suite-admin", true, Vec::new()).await;
  let update = |groups, admin, enabled| UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled,
    groups,
    admin,
    super_admin: None,
    cidr_whitelist: None,
  };
  let err = update(Some(vec![String::from("more")]), None, None)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::BAD_REQUEST);
  // (The flags are not a plain admin's to change on anyone: the
  // privilege refusal comes first.)
  let err = update(None, Some(false), None)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);
  // Not even a super admin's: the rule would undo it.
  let super_admin = query::user::create_user(CreateUser {
    username: String::from("workload-suite-super"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
    super_admin: Some(true),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let super_admin = crate::auth::middleware::Client::User(
    query::user::get_user_entity(super_admin.id.0)
      .await
      .unwrap(),
  );
  for refused in [
    update(None, Some(false), None),
    UpdateUser {
      super_admin: Some(true),
      ..update(None, None, None)
    },
  ] {
    let err = refused
      .resolve(&write_args(super_admin.clone()))
      .await
      .unwrap_err();
    assert_eq!(err.status, mogh_error::StatusCode::BAD_REQUEST);
  }
  // ...while enabling / disabling it is.
  let enabled = update(None, None, Some(true))
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert!(enabled.enabled);
  assert_eq!(enabled.workload.unwrap().rule_id, deploy.id);
  // It never holds a credential or the super admin flag, whoever
  // writes the row.
  for forbidden in [
    "password = 'hash'",
    // A complete TOTP envelope, under a key that exists.
    "totp_encryption_key = \
      (SELECT id FROM encryption_keys ORDER BY created_at LIMIT 1), \
      totp_key = 'k', totp_key_nonce = 'n', \
      totp_data = 'd', totp_data_nonce = 'n'",
    "passkey = '{}'",
    "super_admin = TRUE",
    "workload_rule = NULL",
  ] {
    let err = sqlx::query(sqlx::AssertSqlSafe(format!(
      "UPDATE users SET {forbidden} WHERE id = $1"
    )))
    .bind(crate::db::sql::id_uuid(&user.id).unwrap())
    .execute(crate::db::pool())
    .await
    .expect_err(forbidden);
    assert_eq!(
      err.as_database_error().and_then(|e| e.constraint()),
      Some("users_workload"),
      "{forbidden}"
    );
  }

  // ==== removal ====

  // A rule taken off its issuer takes its user along, in the same
  // write. The other rules' users stay.
  let mut without_plan = github.clone();
  without_plan.rules.retain(|rule| rule.id != plan.id);
  without_plan.name = String::from("Github Actions");
  ti::update_issuer(without_plan.clone()).await.unwrap();
  assert_eq!(ti::list_issuers().await.unwrap()[0], without_plan);
  assert!(
    find_workload_user(&github.id, &plan.id)
      .await
      .unwrap()
      .is_none()
  );
  assert!(
    find_workload_user(&github.id, &deploy.id)
      .await
      .unwrap()
      .is_some()
  );

  // The startup prune only takes users whose rule exists nowhere:
  // not on a stored issuer, not in the Core config.
  let static_rule = (String::from("static-ci"), odd.id.clone());
  assert_eq!(
    prune_workload_users(std::slice::from_ref(&static_rule))
      .await
      .unwrap(),
    0
  );
  assert_eq!(prune_workload_users(&[]).await.unwrap(), 1);
  assert!(
    find_workload_user("static-ci", &odd.id)
      .await
      .unwrap()
      .is_none()
  );

  // Deleting an issuer deletes the users of all its rules.
  ti::delete_issuer(github.id.clone()).await.unwrap();
  ti::delete_issuer(cluster.id.clone()).await.unwrap();
  assert!(ti::list_issuers().await.unwrap().is_empty());
  let left: i64 = sqlx::query_scalar(
    "SELECT COUNT(*) FROM users WHERE workload_issuer IS NOT NULL",
  )
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(left, 0);
}
