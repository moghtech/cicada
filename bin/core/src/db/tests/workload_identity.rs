use super::*;

/// Workload identity: stored trusted issuers round trip as the auth
/// server sent them, and each of their rules keeps one user, whom
/// the rule alone defines — created enabled and never an
/// admin, its groups applied on every exchange, groups and enabled
/// state applied whenever the rule is saved (also through the auth
/// server's `sync_workload_users`) and not editable, without any
/// credential of its own (by CHECK), and gone with the rule, the
/// issuer, or (for the Core config's) the next start.
pub(super) async fn workload_identity_suite() {
  use mogh_auth_client::config::{
    TrustedIssuer, TrustedIssuerKeys, WorkloadClaim, WorkloadRule,
  };
  use mogh_auth_server::{
    AuthImpl as _, provider::workload::WorkloadAccess,
    user::AuthUserImpl as _,
  };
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

  // A rule makes no admin: `admin` on one is refused (400) on the
  // create and the update, through the auth server's hooks as well.
  // Nothing is stored (the listing below).
  let admin_rule = || WorkloadRule {
    admin: true,
    ..rule("wlRuleAdmin00001", "Admin", &["ops"])
  };
  let makes_no_admin = |err: mogh_error::Error| {
    assert_eq!(err.status, mogh_error::StatusCode::BAD_REQUEST);
    let message = format!("{:#}", err.error);
    assert!(
      message.contains("The rule 'Admin' sets 'admin'"),
      "{message}"
    );
  };
  let mut with_admin_rule = github.clone();
  with_admin_rule.rules.push(admin_rule());
  makes_no_admin(
    ti::create_issuer(issuer("wlIssuerAdmin001", vec![admin_rule()]))
      .await
      .unwrap_err(),
  );
  makes_no_admin(
    crate::auth::CicadaAuthImpl
      .create_trusted_issuer(issuer(
        "wlIssuerAdmin001",
        vec![admin_rule()],
      ))
      .await
      .unwrap_err(),
  );
  makes_no_admin(
    ti::update_issuer(with_admin_rule.clone())
      .await
      .unwrap_err(),
  );
  makes_no_admin(
    crate::auth::CicadaAuthImpl
      .update_trusted_issuer(with_admin_rule)
      .await
      .unwrap_err(),
  );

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
  // says, with the rule's groups, and never an admin.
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
  assert!(!user.admin);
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

  // A disabled user (its rule or issuer disabled, see below) is
  // refused (rather than handed a token every request rejects), and
  // left exactly as it is.
  let disable = |enabled| UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled: Some(enabled),
    groups: None,
    admin: None,
    cidr_whitelist: None,
  };
  let disabled =
    query::user::update_user(disable(false)).await.unwrap();
  let mut promoted = deploy.clone();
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

  // The rule is the full definition: a changed rule, as saved on
  // its issuer (and whatever happened to the row in between), is
  // applied on the next exchange.
  ti::update_issuer(issuer(
    "wlIssuerGithub01",
    vec![promoted.clone(), plan.clone()],
  ))
  .await
  .unwrap();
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
  assert!(!synced.admin);
  assert!(synced.enabled);
  assert_eq!(
    synced.workload.unwrap().last_subject,
    "repo:org/app:ref:refs/tags/v1"
  );

  // A rule edited on its issuer reaches the user right away, not
  // on its next exchange: the tokens it already holds must not
  // keep a group the rule lost...
  let mut edited = github.clone();
  edited.rules[0].groups = vec![String::from("readers")];
  ti::update_issuer(edited.clone()).await.unwrap();
  let reached = query::user::get_user(&user.id.0).await.unwrap();
  assert!(!reached.admin);
  assert_eq!(reached.groups, ["readers"]);
  // ...and a disabled rule (or issuer) disables its user, whose
  // tokens are then refused, and grants nothing at all: the way to
  // stop a compromised workload, whose user would never come back
  // for another exchange to be stripped by.
  edited.rules[0].enabled = false;
  ti::update_issuer(edited.clone()).await.unwrap();
  let stripped = query::user::get_user(&user.id.0).await.unwrap();
  assert!(!stripped.enabled);
  assert!(!stripped.admin && stripped.groups.is_empty());
  edited.rules[0].enabled = true;
  edited.enabled = false;
  ti::update_issuer(edited).await.unwrap();
  let stripped = query::user::get_user(&user.id.0).await.unwrap();
  assert!(!stripped.enabled);
  assert!(!stripped.admin && stripped.groups.is_empty());
  // The Core config's rules are applied the same way at startup,
  // the same user working again with its rule.
  let changed = crate::db::query::user::apply_workload_rules(
    crate::db::pool(),
    &github.id,
    &crate::db::query::trusted_issuer::rule_grants(&github),
  )
  .await
  .unwrap();
  // Enabled again: reported as such (its grants came back too).
  assert!(changed.disabled.is_empty() && changed.deleted.is_empty());
  assert_eq!(changed.enabled.len(), 1);
  assert_eq!(changed.enabled[0].id.0, user.id.0);
  assert_eq!(changed.regranted, 0);
  let restored = query::user::get_user(&user.id.0).await.unwrap();
  assert_eq!(restored.groups, ["deployers"]);
  assert!(restored.enabled);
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
  let odd_user = crate::db::tests::orphan_workload_user(
    "wlStaticCi000001",
    &odd.id,
    &odd.name,
    &[],
    "",
  )
  .await
  .0;
  assert!(
    odd_user.username.starts_with("workload--n-code---spaces-")
  );
  assert!(odd_user.username.len() <= 100);
  crate::auth::CicadaAuthImpl
    .validate_username(&odd_user.username)
    .unwrap();

  // ==== guards ====

  // Its access is the rule's: not editable on the user...
  let admin = manager_client("workload-suite-manager").await;
  let update = |groups, admin, enabled| UpdateUser {
    id: user.id.clone(),
    username: None,
    enabled,
    groups,
    admin,
    cidr_whitelist: None,
  };
  let err = update(Some(vec![String::from("more")]), None, None)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::BAD_REQUEST);
  // (The admin flag is not a manager's to change on anyone: the
  // privilege refusal comes first.)
  let err = update(None, Some(false), None)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);
  // Not even an admin's: the rule would undo it.
  let root = query::user::create_user(CreateUser {
    username: String::from("workload-suite-root"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let root_user = crate::auth::AuthUser::from(
    query::user::get_user(&root.id.0).await.unwrap(),
  );
  let root = crate::auth::middleware::Client::User(
    query::user::get_user_entity(root.id.0).await.unwrap(),
  );
  for admin_flag in [false, true] {
    let err = update(None, Some(admin_flag), None)
      .resolve(&write_args(root.clone()))
      .await
      .unwrap_err();
    assert_eq!(err.status, mogh_error::StatusCode::BAD_REQUEST);
  }
  // Nor is enabling / disabling it: that is the rule's (and its
  // issuer's) state, and the next save of the issuer would undo it.
  for caller in [&admin, &root] {
    for enabled in [false, true] {
      let err = update(None, None, Some(enabled))
        .resolve(&write_args(caller.clone()))
        .await
        .unwrap_err();
      assert_eq!(err.status, mogh_error::StatusCode::BAD_REQUEST);
    }
  }
  // Its ip whitelist stays editable.
  let whitelisted = UpdateUser {
    cidr_whitelist: Some(vec![String::from("10.0.0.0/8")]),
    ..update(None, None, None)
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert!(whitelisted.enabled);
  assert_eq!(whitelisted.workload.unwrap().rule_id, deploy.id);

  // ==== through the auth server ====

  // The auth api's UpdateTrustedIssuer stores the issuer with the
  // update hook, then calls `sync_workload_users`: the update goes
  // through end to end, the rule's user disabled with its rule...
  let manage = mogh_auth_server::api::manage::issuer::update_issuer;
  let mut disabled = github.clone();
  disabled.rules[0].enabled = false;
  manage(
    std::sync::Arc::new(crate::auth::CicadaAuthImpl),
    &root_user,
    disabled,
  )
  .await
  .unwrap();
  let off = query::user::get_user(&user.id.0).await.unwrap();
  assert!(!off.enabled && !off.admin && off.groups.is_empty());
  // ...where the sync applies a stored issuer as it is stored, not
  // the (possibly stale) rules it is handed...
  crate::auth::CicadaAuthImpl
    .sync_workload_users(
      github.id.clone(),
      WorkloadAccess::of_issuer(&github),
    )
    .await
    .unwrap();
  assert!(!query::user::get_user(&user.id.0).await.unwrap().enabled);
  // ...and enabled again with it.
  manage(
    std::sync::Arc::new(crate::auth::CicadaAuthImpl),
    &root_user,
    github.clone(),
  )
  .await
  .unwrap();
  let on = query::user::get_user(&user.id.0).await.unwrap();
  assert!(on.enabled && !on.admin);
  assert_eq!(on.groups, ["deployers"]);
  // It never holds a credential or the admin flag, whoever
  // writes the row.
  for forbidden in [
    "password = 'hash'",
    // A complete TOTP envelope, under a key that exists.
    "totp_encryption_key = \
      (SELECT id FROM encryption_keys WHERE archived IS NULL \
        ORDER BY created_at LIMIT 1), \
      totp_key = 'k', totp_key_nonce = 'n', \
      totp_data = 'd', totp_data_nonce = 'n'",
    "passkey = '{}'",
    "admin = TRUE",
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

  // The startup prune only takes users whose rule is on no issuer
  // in effect: listed as live, the orphan's rule keeps its user.
  let static_rule =
    (String::from("wlStaticCi000001"), odd.id.clone());
  assert!(
    prune_workload_users(std::slice::from_ref(&static_rule))
      .await
      .unwrap()
      .is_empty()
  );
  assert_eq!(prune_workload_users(&[]).await.unwrap().len(), 1);
  assert!(
    find_workload_user("wlStaticCi000001", &odd.id)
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

/// Every workload user an issuer's save or the startup sync
/// disables, enables again or deletes is a record of its own (the
/// save's caller, or the `System` actor), once: the auth server's
/// re-sync after a save, and a sync finding the users in line,
/// record nothing more. A change of groups alone is not recorded.
pub(super) async fn workload_sync_audit_suite() {
  use cicada_client::entities::{
    ClientType,
    log::{LogOperation, LogRecord, LogTargetKind},
  };
  use mogh_auth_client::config::{
    TrustedIssuer, TrustedIssuerKeys, WorkloadClaim, WorkloadRule,
  };
  use mogh_auth_server::{
    AuthImpl as _, provider::workload::WorkloadAccess,
  };

  use crate::{
    auth::{CicadaAuthImpl, audit, trusted_issuer as ti},
    db::query::{log::LogFilters, user::WorkloadUser},
  };

  let rule =
    |id: &str, enabled: bool, groups: &[&str]| WorkloadRule {
      id: String::from(id),
      name: format!("Rule {id}"),
      enabled,
      claims: vec![WorkloadClaim {
        claim: String::from("repository_id"),
        pattern: String::from("4321"),
      }],
      groups: groups.iter().map(|group| group.to_string()).collect(),
      admin: false,
      token_ttl_secs: 900,
    };
  let issuer = |rules: Vec<WorkloadRule>| TrustedIssuer {
    id: String::from("wlIssuerSyncAud1"),
    name: String::from("Sync Audit CI"),
    enabled: true,
    issuer: String::from("https://sync-audit.example.com"),
    keys: TrustedIssuerKeys::Discovery {},
    audiences: vec![String::from("cicada")],
    max_token_age_secs: 0,
    rules,
  };
  let deploy = |enabled: bool, groups: &[&str]| {
    rule("wlRuleSyncAud001", enabled, groups)
  };
  let plan = rule("wlRuleSyncAud002", true, &["readers"]);
  ti::create_issuer(issuer(vec![
    deploy(true, &["deployers"]),
    plan.clone(),
  ]))
  .await
  .unwrap();
  let user_of = |rule: &WorkloadRule| {
    query::user::get_or_create_workload_user(WorkloadUser {
      issuer_id: String::from("wlIssuerSyncAud1"),
      rule_id: rule.id.clone(),
      rule_name: rule.name.clone(),
      subject: String::from("repo:sync-audit"),
    })
  };
  let (deploy_user, _) =
    user_of(&deploy(true, &["deployers"])).await.unwrap();
  let (plan_user, _) = user_of(&plan).await.unwrap();

  let saver = query::user::create_user(CreateUser {
    username: String::from("sync-audit-super"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let saver_auth = crate::auth::AuthUser::from(
    query::user::get_user(&saver.id.0).await.unwrap(),
  );
  // A save as the auth api makes it (the update hook, then
  // `sync_workload_users`), in a request of the saver.
  let save = |issuer: TrustedIssuer| {
    mogh_auth_server::scope_request_context(
      mogh_auth_server::RequestContext::new(
        TEST_IP,
        "UpdateTrustedIssuer",
        Some(saver.id.0.clone()),
      ),
      mogh_auth_server::api::manage::issuer::update_issuer(
        std::sync::Arc::new(CicadaAuthImpl),
        &saver_auth,
        issuer,
      ),
    )
  };
  let user_rows = |user: &crate::db::records::UserRecord| {
    let target = crate::db::sql::id_uuid(&user.id).unwrap();
    async move {
      query::log::list_logs(
        LogFilters {
          targets: vec![target],
          target_kinds: vec![LogTargetKind::User],
          ..Default::default()
        },
        &[],
        Page::ALL,
        Default::default(),
      )
      .await
      .unwrap()
    }
  };
  // Recording runs on spawned tasks: wait for `count`, then a
  // moment more to see nothing else lands.
  let settled = |user: crate::db::records::UserRecord,
                 count: usize| async move {
    for _ in 0..250 {
      if user_rows(&user).await.len() >= count {
        break;
      }
      tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let rows: Vec<LogRecord> = user_rows(&user).await;
    assert_eq!(rows.len(), count, "{} rows: {rows:?}", user.username);
    rows
  };
  let as_saver = |row: &LogRecord, operation: LogOperation| {
    assert_eq!(row.operation, operation, "{row:?}");
    assert_eq!(row.method, "UpdateTrustedIssuer", "{row:?}");
    assert_eq!(row.actor.kind, ClientType::User, "{row:?}");
    assert_eq!(row.actor.id, saver.id.0, "{row:?}");
    assert_eq!(row.ip, TEST_IP.to_string(), "{row:?}");
  };

  // Disabling the deploy rule disables its user: one Update row,
  // named, by the saver. The plan rule's user is untouched.
  save(issuer(vec![deploy(false, &["deployers"]), plan.clone()]))
    .await
    .unwrap();
  let rows = settled(deploy_user.clone(), 1).await;
  as_saver(&rows[0], LogOperation::Update);
  assert_eq!(
    rows[0].target.as_ref().unwrap().name.as_deref(),
    Some(deploy_user.username.as_str())
  );
  settled(plan_user.clone(), 0).await;

  // Its groups changing while disabled: nothing (the user already
  // holds no groups), and a groups-only change of an enabled rule
  // is not recorded either.
  save(issuer(vec![
    deploy(false, &["deployers", "ops"]),
    rule("wlRuleSyncAud002", true, &["readers", "writers"]),
  ]))
  .await
  .unwrap();
  settled(deploy_user.clone(), 1).await;
  settled(plan_user.clone(), 0).await;

  // Enabled again: a second Update row.
  save(issuer(vec![deploy(true, &["deployers"]), plan.clone()]))
    .await
    .unwrap();
  let rows = settled(deploy_user.clone(), 2).await;
  for row in &rows {
    as_saver(row, LogOperation::Update);
  }

  // The startup sync, as Core's own work: a user drifted out of
  // line behind the api is brought back, recorded as `System`.
  sqlx::query("UPDATE users SET enabled = FALSE WHERE id = $1")
    .bind(crate::db::sql::id_uuid(&deploy_user.id).unwrap())
    .execute(crate::db::pool())
    .await
    .unwrap();
  let stored =
    issuer(vec![deploy(true, &["deployers"]), plan.clone()]);
  audit::system_scoped(
    "SyncWorkloadUsers",
    CicadaAuthImpl.sync_workload_users(
      stored.id.clone(),
      WorkloadAccess::of_issuer(&stored),
    ),
  )
  .await
  .unwrap();
  let rows = settled(deploy_user.clone(), 3).await;
  let system = rows
    .iter()
    .find(|row| row.method == "SyncWorkloadUsers")
    .unwrap();
  assert_eq!(system.operation, LogOperation::Update);
  assert_eq!(system.actor.kind, ClientType::System);
  assert_eq!(system.actor.name, "Core");
  assert_eq!(system.ip, "0.0.0.0");
  // Outside any scope (tests, direct calls) a sync records nothing.
  sqlx::query("UPDATE users SET enabled = FALSE WHERE id = $1")
    .bind(crate::db::sql::id_uuid(&deploy_user.id).unwrap())
    .execute(crate::db::pool())
    .await
    .unwrap();
  CicadaAuthImpl
    .sync_workload_users(
      stored.id.clone(),
      WorkloadAccess::of_issuer(&stored),
    )
    .await
    .unwrap();
  assert!(
    query::user::get_user(&deploy_user.id.0)
      .await
      .unwrap()
      .enabled
  );
  settled(deploy_user.clone(), 3).await;

  // A rule removed: its user deleted, one Delete row which keeps
  // the name.
  save(issuer(vec![deploy(true, &["deployers"])]))
    .await
    .unwrap();
  let rows = settled(plan_user.clone(), 1).await;
  as_saver(&rows[0], LogOperation::Delete);
  assert_eq!(
    rows[0].target.as_ref().unwrap().name.as_deref(),
    Some(plan_user.username.as_str())
  );

  // The issuer deleted: its remaining user goes with it, a Delete
  // row of the delete.
  mogh_auth_server::scope_request_context(
    mogh_auth_server::RequestContext::new(
      TEST_IP,
      "DeleteTrustedIssuer",
      Some(saver.id.0.clone()),
    ),
    CicadaAuthImpl
      .delete_trusted_issuer(String::from("wlIssuerSyncAud1")),
  )
  .await
  .unwrap();
  let rows = settled(deploy_user.clone(), 4).await;
  let deleted = rows
    .iter()
    .find(|row| row.method == "DeleteTrustedIssuer")
    .unwrap();
  assert_eq!(deleted.operation, LogOperation::Delete);
  assert_eq!(deleted.actor.id, saver.id.0);

  // The startup prune: a user whose rule exists nowhere, deleted
  // and recorded as `System`.
  let (stray, _) = crate::db::tests::orphan_workload_user(
    "wlIssuerSyncGone",
    "wlRuleSyncGone01",
    "Gone",
    &[],
    "repo:gone",
  )
  .await;
  // The auth server's hook, at the end of its sync of every issuer.
  audit::system_scoped(
    "SyncWorkloadUsers",
    CicadaAuthImpl.remove_workload_users_except(Vec::new()),
  )
  .await
  .unwrap();
  assert!(query::user::get_user(&stray.id.0).await.is_err());
  let rows = settled(stray.clone(), 1).await;
  assert_eq!(rows[0].operation, LogOperation::Delete);
  assert_eq!(rows[0].actor.kind, ClientType::System);
}

/// The user of a workload rule whose group holds every capability
/// (the `manager` role) manages, but creates no credential (C1-3):
/// onboarding and recovery keys, the public keys of a device (new
/// or its own), users with a password are refused (403), which
/// would outlive the rule. Its other writes go through: a device
/// created without a key among them, which only a recovery key
/// (refused it) makes a credential.
pub(super) async fn workload_credentials_suite() {
  use cicada_client::api::write::{
    CreateDevice, CreateOnboardingKey, CreateRecoveryKey,
    UpdateDevice,
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("wl-cred-managers"),
    enabled: true,
    groups: Some(vec![String::from("wl-cred-managers")]),
    roles: Some(vec![String::from("manager")]),
    capabilities: None,
    environments: scope_all(),
    filesystems: scope_all(),
    encryption_keys: scope_all(),
    providers: scope_all(),
    managed_groups: scope_all(),
  })
  .await
  .unwrap();
  let (workload, _) = crate::db::tests::orphan_workload_user(
    "wlCredIssuer0001",
    "wlCredManagerRl1",
    "Credential Manager",
    &["wl-cred-managers"],
    "repo:org/app",
  )
  .await;
  let workload = write_args(crate::auth::middleware::Client::User(
    query::user::get_user_entity(workload.id.0.clone())
      .await
      .unwrap(),
  ));
  let device = query::device::create_device(CreateDevice {
    name: String::from("wl-cred-device"),
    public_keys: vec![test_public_key("wl-cred-device")],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  })
  .await
  .unwrap();
  let forbidden = |res: mogh_error::Result<()>, label: &str| {
    let e = res.expect_err(label);
    assert_eq!(e.status, StatusCode::FORBIDDEN, "{label}");
    assert!(
      format!("{:#}", e.error).contains("can't create credentials"),
      "{label}"
    );
  };
  forbidden(
    CreateOnboardingKey {
      name: String::from("wl-cred-onboarding"),
      private_key: None,
      enabled: true,
      expires: 0,
      device_key_max_age_secs: 0,
      groups: None,
      cidr_whitelist: None,
      device_delete_after_disconnect_secs: 0,
      issuer_id: None,
      rule_id: None,
    }
    .resolve(&workload)
    .await
    .map(|_| ()),
    "an onboarding key",
  );
  forbidden(
    CreateRecoveryKey {
      device: device.id.clone(),
      expires: 0,
    }
    .resolve(&workload)
    .await
    .map(|_| ()),
    "a recovery key",
  );
  forbidden(
    CreateDevice {
      name: String::from("wl-cred-new-device"),
      public_keys: vec![test_public_key("wl-cred-new-device")],
      enabled: true,
      groups: Vec::new(),
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    }
    .resolve(&workload)
    .await
    .map(|_| ()),
    "a device with a key",
  );
  let update = |public_keys: Option<Vec<String>>| UpdateDevice {
    id: device.id.clone(),
    name: Some(String::from("wl-cred-renamed")),
    public_keys,
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  };
  forbidden(
    update(Some(vec![test_public_key("wl-cred-own-key")]))
      .resolve(&workload)
      .await
      .map(|_| ()),
    "a device's public keys",
  );
  forbidden(
    CreateUser {
      username: String::from("wl-cred-user"),
      password: Some(String::from("a-password-of-some-length")),
      avatar: None,
      enabled: true,
      groups: None,
      admin: None,
      cidr_whitelist: None,
    }
    .resolve(&workload)
    .await
    .map(|_| ()),
    "a user with a password",
  );
  // What creates no credential goes through.
  update(None).resolve(&workload).await.unwrap();
  // A device without a key: prepared by the workload (Terraform in
  // CI), given its first key by someone who may mint one.
  let prepared = CreateDevice {
    name: String::from("wl-cred-prepared"),
    public_keys: Vec::new(),
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  }
  .resolve(&workload)
  .await
  .unwrap();
  assert!(prepared.public_keys.is_empty());
  forbidden(
    CreateRecoveryKey {
      device: prepared.id.clone(),
      expires: 0,
    }
    .resolve(&workload)
    .await
    .map(|_| ()),
    "a recovery key for the device it prepared",
  );
  query::device::delete_device(prepared.id.0).await.unwrap();
  CreateUser {
    username: String::from("wl-cred-passwordless"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: None,
    cidr_whitelist: None,
  }
  .resolve(&workload)
  .await
  .unwrap();
  // No workload user left behind: its issuer is stored nowhere, so
  // the later suites' prunes would take it.
  sqlx::query(
    "DELETE FROM users WHERE workload_issuer = 'wlCredIssuer0001'",
  )
  .execute(crate::db::pool())
  .await
  .unwrap();
  query::policy::delete_policy(policy.id).await.unwrap();
}

/// TokenReview trusted issuers (C2): the reviewer credential is
/// blanked out of the stored config and envelope encrypted under
/// the app key (409 while none is chosen); the loader hands the
/// auth server the decrypted issuer while reads stay blanked; an
/// update keeps, replaces or clears the envelope; the exchange asks
/// the cluster, carrying the credential and the issuer's audiences,
/// and maps its answers (authenticated / rejected / unreachable);
/// the credential follows the app key and its envelope rotates.
/// An `in_cluster` issuer stores nothing and reviews with Core's
/// own mounted account, read fresh for every review; an
/// undecryptable credential refuses only updates which keep one in
/// use, while a switch to a credential-less source clears it.
/// A `device` issuer may only name a device row that exists (by id,
/// 400 otherwise) and reviews through that periphery's live
/// connection, carrying the token and the issuer's audiences: the
/// cluster's refusal is a 400 naming its (escaped) error, and
/// everything else — the device offline or dead, an application
/// loader, a periphery answering 404 (too old), a failed review, an
/// answer that does not parse — leaves the issuer unavailable (503).
/// While an issuer names a device, only an admin changes who can
/// connect as it: new public keys, a recovery key (one minted before
/// recovers it no more), its delete (a batch leaves it out).
pub(super) async fn token_review_suite() {
  use std::sync::{Arc, Mutex};

  use cicada_client::{
    api::{
      write::{CreateDevice, RotateTrustedIssuerEnvelopeKey},
      ws::{CoreWsFrame, WsResponse},
    },
    entities::{device::DeviceId, typeid::ResourceId as _},
  };
  use mogh_auth_client::config::{
    TokenReviewConfig, TrustedIssuer, TrustedIssuerKeys,
    WorkloadClaim, WorkloadRule,
  };
  use mogh_auth_server::api::token::verify_workload_token;
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  use crate::{
    auth::trusted_issuer as ti, db::query::trusted_issuer as tiq,
  };

  const ISSUER_URL: &str =
    "https://kubernetes.default.svc.cluster.local";
  const AUDIENCE: &str = "https://cicada.example.com";

  type Reviews = Arc<Mutex<Vec<(String, serde_json::Value)>>>;

  /// A mock cluster TokenReview endpoint: answers as told, records
  /// the bearer credential and body of every request.
  async fn serve_cluster(
    answer: serde_json::Value,
  ) -> (String, Reviews) {
    use axum::{Json, Router, routing::post};
    let listener =
      tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address =
      format!("http://{}", listener.local_addr().unwrap());
    let requests = Reviews::default();
    let seen = requests.clone();
    let router = Router::new().route(
      "/apis/authentication.k8s.io/v1/tokenreviews",
      post(
        move |headers: axum::http::HeaderMap,
              Json(body): Json<serde_json::Value>| {
          let seen = seen.clone();
          let answer = answer.clone();
          async move {
            let bearer = headers
              .get("authorization")
              .and_then(|value| value.to_str().ok())
              .and_then(|value| value.strip_prefix("Bearer "))
              .unwrap_or_default()
              .to_string();
            seen.lock().unwrap().push((bearer, body));
            (axum::http::StatusCode::CREATED, Json(answer))
          }
        },
      ),
    );
    tokio::spawn(async move {
      axum::serve(listener, router).await.unwrap();
    });
    (address, requests)
  }

  fn authenticated(username: &str) -> serde_json::Value {
    serde_json::json!({
      "status": {
        "authenticated": true,
        "user": { "username": username },
        "audiences": [AUDIENCE],
      }
    })
  }

  fn review_issuer(
    id: &str,
    url: &str,
    token: &str,
  ) -> TrustedIssuer {
    TrustedIssuer {
      id: String::from(id),
      name: format!("Cluster {id}"),
      enabled: true,
      issuer: String::from(ISSUER_URL),
      keys: TrustedIssuerKeys::TokenReview(TokenReviewConfig {
        url: String::from(url),
        ca: String::new(),
        token: String::from(token),
        device: String::new(),
        in_cluster: false,
      }),
      audiences: vec![String::from(AUDIENCE)],
      max_token_age_secs: 0,
      rules: vec![WorkloadRule {
        id: format!("{id}Rule"),
        name: String::from("Pods"),
        enabled: true,
        claims: vec![WorkloadClaim {
          claim: String::from("sub"),
          pattern: String::from("system:serviceaccount:ci:*"),
        }],
        groups: vec![String::from("tr-pods")],
        admin: false,
        token_ttl_secs: 900,
      }],
    }
  }

  fn in_cluster_issuer(id: &str) -> TrustedIssuer {
    let mut issuer = review_issuer(id, "", "");
    issuer.keys = TrustedIssuerKeys::TokenReview(TokenReviewConfig {
      in_cluster: true,
      ..Default::default()
    });
    issuer
  }

  /// A service account JWT the mock cluster vouches for: the
  /// signature is garbage, the review is the trust.
  fn pod_jwt() -> String {
    use data_encoding::BASE64URL_NOPAD;
    let now = chrono::Utc::now().timestamp();
    let encode = |value: &serde_json::Value| {
      BASE64URL_NOPAD.encode(value.to_string().as_bytes())
    };
    format!(
      "{}.{}.c2lnbmF0dXJl",
      encode(&serde_json::json!({"alg": "RS256", "typ": "JWT"})),
      encode(&serde_json::json!({
        "iss": ISSUER_URL,
        "sub": "system:serviceaccount:ci:runner",
        "aud": [AUDIENCE],
        "exp": now + 300,
        "iat": now - 10,
      })),
    )
  }

  async fn stored_row(
    issuer_id: &str,
  ) -> (serde_json::Value, Option<String>, Option<uuid::Uuid>) {
    sqlx::query_as(
      "SELECT config, credential_data, encryption_key \
      FROM trusted_issuers WHERE issuer_id = $1",
    )
    .bind(issuer_id)
    .fetch_one(crate::db::pool())
    .await
    .unwrap()
  }

  let (address, requests) =
    serve_cluster(authenticated("system:serviceaccount:ci:runner"))
      .await;

  // ==== storage needs the app key ====

  let previous_default =
    query::encryption_key::default_encryption_key()
      .await
      .unwrap();
  let k1 = seeded_memory_key("token-review-k1", 81).await;
  let k2 = seeded_memory_key("token-review-k2", 82).await;
  query::encryption_key::update_encryption_key(set_default_key(
    &k1.id, true,
  ))
  .await
  .unwrap();

  // No app key chosen: a reviewer credential cannot be stored.
  let refused = ti::create_issuer(review_issuer(
    "tiRev00000000001",
    &address,
    "rev-secret",
  ))
  .await
  .unwrap_err();
  assert_eq!(refused.status, StatusCode::CONFLICT);

  query::encryption_key::update_encryption_key(set_app_key(
    &k1.id, true,
  ))
  .await
  .unwrap();

  // ==== storage ====

  let row_id = ti::create_issuer(review_issuer(
    "tiRev00000000001",
    &address,
    "rev-secret",
  ))
  .await
  .unwrap();

  // The credential is nowhere on the row in the clear.
  let (config, envelope, key) = stored_row("tiRev00000000001").await;
  assert_eq!(config["keys"]["params"]["token"], "");
  assert_eq!(config["keys"]["source"], "TokenReview");
  assert!(!config.to_string().contains("rev-secret"));
  assert!(!envelope.unwrap().contains("rev-secret"));
  assert!(key.is_some(), "the envelope names its key");

  // ==== one enabled TokenReview issuer per issuer url ====

  // The auth server's manage api refuses (409) an issuer which
  // would leave an enabled TokenReview issuer sharing its issuer url
  // with any other enabled issuer, keys-based ones included: the
  // exchange tries every enabled issuer of a token's `iss`, and
  // trying a TokenReview candidate posts the whole bearer token to
  // that candidate's cluster, so each cluster would get the other's
  // live tokens. Disabled ones collide with nothing until enabled.
  let issuer_admin = crate::auth::AuthUser::from(
    query::user::get_user(
      &admin_client("token-review-issuers")
        .await
        .as_user()
        .unwrap()
        .id
        .0,
    )
    .await
    .unwrap(),
  );
  let manage_create = |issuer: TrustedIssuer| {
    mogh_auth_server::api::manage::issuer::create_issuer(
      &crate::auth::CicadaAuthImpl,
      &issuer_admin,
      issuer,
    )
  };
  let shares_the_url = |err: mogh_error::Error, case: &str| {
    assert_eq!(err.status, StatusCode::CONFLICT, "{case}");
    assert!(
      format!("{:#}", err.error)
        .contains("already uses this issuer url"),
      "{case}: {:#}",
      err.error
    );
  };
  shares_the_url(
    manage_create(review_issuer(
      "tiRev00000000002",
      &address,
      "rev-secret-2",
    ))
    .await
    .unwrap_err(),
    "another TokenReview issuer",
  );
  // Verified by its keys, an issuer of the url would still have its
  // tokens posted to the TokenReview issuer's cluster.
  let mut by_keys = review_issuer("tiRev00000000003", &address, "");
  by_keys.keys = TrustedIssuerKeys::Discovery {};
  shares_the_url(
    manage_create(by_keys).await.unwrap_err(),
    "a keys issuer",
  );
  let mut disabled =
    review_issuer("tiRev00000000002", &address, "rev-secret-2");
  disabled.enabled = false;
  let mut disabled =
    manage_create(disabled.clone()).await.unwrap().issuer;
  disabled.enabled = true;
  shares_the_url(
    mogh_auth_server::api::manage::issuer::update_issuer(
      Arc::new(crate::auth::CicadaAuthImpl),
      &issuer_admin,
      disabled.clone(),
    )
    .await
    .unwrap_err(),
    "enabled again",
  );
  ti::delete_issuer(disabled.id.clone()).await.unwrap();
  // An issuer stored past the rule (a row from before it) shares
  // the url: the TokenReview issuer is never reviewed then, the
  // exchange is unavailable (503) and the cluster gets no token.
  let mut stored_past =
    review_issuer("tiRev00000000003", &address, "");
  stored_past.keys = TrustedIssuerKeys::Static(String::from("{}"));
  ti::create_issuer(stored_past).await.unwrap();
  let reviews_before = requests.lock().unwrap().len();
  let unavailable = verify_workload_token(
    &crate::auth::CicadaAuthImpl,
    std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 1)),
    &pod_jwt(),
    |_, _| true,
  )
  .await
  .unwrap_err();
  assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
  assert_eq!(requests.lock().unwrap().len(), reviews_before);
  ti::delete_issuer(String::from("tiRev00000000003"))
    .await
    .unwrap();
  crate::auth::trusted_issuer::invalidate_cache();

  // The auth server gets it back decrypted; the record stays
  // blanked and tells a credential is set and where it rests.
  let listed = ti::list_issuers().await.unwrap();
  let issuer = listed
    .iter()
    .find(|issuer| issuer.id == "tiRev00000000001")
    .unwrap();
  assert_eq!(issuer.keys.review_token(), Some("rev-secret"));
  let records = tiq::list_trusted_issuer_records().await.unwrap();
  let record = records
    .iter()
    .find(|record| record.issuer_id == "tiRev00000000001")
    .unwrap();
  assert!(record.secret_set);
  assert_eq!(record.encryption_key.as_ref().unwrap().0, k1.id.0);
  assert_eq!(record.issuer.keys.review_token(), Some(""));
  assert_eq!(record.id.0, row_id.0);

  // ==== the exchange asks the cluster ====

  let ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
  // One token for the exchange and the comparison below: `pod_jwt`
  // stamps the current second, and two calls can straddle one.
  let presented = pod_jwt();
  let verified = verify_workload_token(
    &crate::auth::CicadaAuthImpl,
    ip,
    &presented,
    |_, _| true,
  )
  .await
  .unwrap();
  assert_eq!(verified.rule.name, "Pods");
  assert_eq!(
    verified.claims["sub"],
    "system:serviceaccount:ci:runner"
  );
  {
    let seen = requests.lock().unwrap();
    let (bearer, body) = seen.last().unwrap();
    assert_eq!(bearer, "rev-secret");
    assert_eq!(
      body["spec"]["audiences"],
      serde_json::json!([AUDIENCE])
    );
    assert_eq!(body["spec"]["token"], presented);
  }

  // A cluster that rejects the token: 400 naming its error. An
  // unreachable one: the issuer is unavailable (503).
  let (rejecting, _) = serve_cluster(serde_json::json!({
    "status": { "authenticated": false, "error": "token expired" }
  }))
  .await;
  ti::update_issuer(review_issuer(
    "tiRev00000000001",
    &rejecting,
    "rev-secret",
  ))
  .await
  .unwrap();
  let rejected = verify_workload_token(
    &crate::auth::CicadaAuthImpl,
    ip,
    &pod_jwt(),
    |_, _| true,
  )
  .await
  .unwrap_err();
  assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", rejected.error).contains("token expired"),
    "{:#}",
    rejected.error
  );
  ti::update_issuer(review_issuer(
    "tiRev00000000001",
    "http://127.0.0.1:1",
    "rev-secret",
  ))
  .await
  .unwrap();
  let unavailable = verify_workload_token(
    &crate::auth::CicadaAuthImpl,
    ip,
    &pod_jwt(),
    |_, _| true,
  )
  .await
  .unwrap_err();
  assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);

  // ==== update semantics ====

  // The same credential (the auth server's merge hands the final
  // one down) keeps the envelope untouched.
  let envelope_before = tiq::get_trusted_issuer_credential(&row_id)
    .await
    .unwrap()
    .unwrap();
  ti::update_issuer(review_issuer(
    "tiRev00000000001",
    &address,
    "rev-secret",
  ))
  .await
  .unwrap();
  let envelope_kept = tiq::get_trusted_issuer_credential(&row_id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(envelope_before.key, envelope_kept.key);
  assert_eq!(envelope_before.data, envelope_kept.data);

  // A new credential replaces it.
  ti::update_issuer(review_issuer(
    "tiRev00000000001",
    &address,
    "rev-secret-2",
  ))
  .await
  .unwrap();
  let listed = ti::list_issuers().await.unwrap();
  let issuer = listed
    .iter()
    .find(|issuer| issuer.id == "tiRev00000000001")
    .unwrap();
  assert_eq!(issuer.keys.review_token(), Some("rev-secret-2"));

  // Another keys source clears the envelope.
  let mut discovery = review_issuer("tiRev00000000001", &address, "");
  discovery.keys = TrustedIssuerKeys::Discovery {};
  ti::update_issuer(discovery).await.unwrap();
  let (_, envelope, key) = stored_row("tiRev00000000001").await;
  assert!(envelope.is_none());
  assert!(key.is_none());
  let records = tiq::list_trusted_issuer_records().await.unwrap();
  let record = records
    .iter()
    .find(|record| record.issuer_id == "tiRev00000000001")
    .unwrap();
  assert!(!record.secret_set);

  // Back to TokenReview for the rotation below.
  ti::update_issuer(review_issuer(
    "tiRev00000000001",
    &address,
    "rev-secret-3",
  ))
  .await
  .unwrap();

  // ==== the credential follows the app key ====

  query::encryption_key::update_encryption_key(set_app_key(
    &k2.id, true,
  ))
  .await
  .unwrap();
  crate::encryption::rotate_app_secrets_onto_key(&k2.id)
    .await
    .unwrap();
  ti::invalidate_cache();
  let (moved_key, _) =
    tiq::get_trusted_issuer_credential_with_key(&row_id)
      .await
      .unwrap();
  assert_eq!(moved_key.unwrap().0, k2.id.0);
  assert_eq!(
    query::encryption_key::count_unrotated_app_secrets(&k2.id)
      .await
      .unwrap(),
    0
  );
  let listed = ti::list_issuers().await.unwrap();
  let issuer = listed
    .iter()
    .find(|issuer| issuer.id == "tiRev00000000001")
    .unwrap();
  assert_eq!(
    issuer.keys.review_token(),
    Some("rev-secret-3"),
    "decrypts under the new app key"
  );

  // ==== the envelope rotates in place ====

  let admin = write_args(admin_client("token-review-admin").await);
  let envelope_before = tiq::get_trusted_issuer_credential(&row_id)
    .await
    .unwrap()
    .unwrap();
  let rotated = RotateTrustedIssuerEnvelopeKey { id: row_id.clone() }
    .resolve(&admin)
    .await
    .unwrap();
  assert!(rotated.secret_set);
  let envelope_after = tiq::get_trusted_issuer_credential(&row_id)
    .await
    .unwrap()
    .unwrap();
  assert_ne!(envelope_before.key, envelope_after.key);
  ti::invalidate_cache();
  let listed = ti::list_issuers().await.unwrap();
  let issuer = listed
    .iter()
    .find(|issuer| issuer.id == "tiRev00000000001")
    .unwrap();
  assert_eq!(issuer.keys.review_token(), Some("rev-secret-3"));

  // ==== an undecryptable credential ====

  // Corrupt the envelope: the issuer lists disabled, and an update
  // keeping a stored credential in use is refused (409) until it is
  // entered again.
  sqlx::query(
    "UPDATE trusted_issuers SET credential_data = 'corrupt' \
    WHERE issuer_id = 'tiRev00000000001'",
  )
  .execute(crate::db::pool())
  .await
  .unwrap();
  ti::invalidate_cache();
  let listed = ti::list_issuers().await.unwrap();
  let issuer = listed
    .iter()
    .find(|issuer| issuer.id == "tiRev00000000001")
    .unwrap();
  assert!(!issuer.enabled, "undecryptable lists disabled");
  let kept = ti::update_issuer(review_issuer(
    "tiRev00000000001",
    &address,
    "",
  ))
  .await
  .unwrap_err();
  assert_eq!(kept.status, StatusCode::CONFLICT);

  // An update moving to a source without a stored credential
  // abandons it instead: switching to in_cluster clears the
  // envelope.
  ti::update_issuer(in_cluster_issuer("tiRev00000000001"))
    .await
    .unwrap();
  let (config, envelope, key) = stored_row("tiRev00000000001").await;
  assert_eq!(config["keys"]["params"]["in_cluster"], true);
  assert!(envelope.is_none());
  assert!(key.is_none());

  // ==== in_cluster reviews with Core's own mounted account ====

  let dir = std::env::temp_dir()
    .join(format!("cicada-in-cluster-{}", uuid::Uuid::new_v4()));
  std::fs::create_dir_all(&dir).unwrap();
  std::fs::write(dir.join("token"), "mounted-reviewer").unwrap();
  *crate::auth::TEST_IN_CLUSTER_ENV.lock().unwrap() =
    Some(mogh_auth_server::provider::workload::InClusterEnv {
      url: address.clone(),
      token_path: dir.join("token"),
      ca_path: dir.join("ca.crt"),
    });
  ti::invalidate_cache();
  let verified = verify_workload_token(
    &crate::auth::CicadaAuthImpl,
    ip,
    &pod_jwt(),
    |_, _| true,
  )
  .await
  .unwrap();
  assert_eq!(verified.rule.name, "Pods");
  {
    let seen = requests.lock().unwrap();
    let (bearer, body) = seen.last().unwrap();
    assert_eq!(bearer, "mounted-reviewer");
    assert_eq!(
      body["spec"]["audiences"],
      serde_json::json!([AUDIENCE])
    );
  }

  // The mount is read for every review, the way the kubelet rotates
  // it: a new token is presented at once.
  std::fs::write(dir.join("token"), "rotated-reviewer").unwrap();
  verify_workload_token(
    &crate::auth::CicadaAuthImpl,
    ip,
    &pod_jwt(),
    |_, _| true,
  )
  .await
  .unwrap();
  {
    let seen = requests.lock().unwrap();
    let (bearer, _) = seen.last().unwrap();
    assert_eq!(bearer, "rotated-reviewer");
  }
  *crate::auth::TEST_IN_CLUSTER_ENV.lock().unwrap() = None;
  std::fs::remove_dir_all(&dir).ok();

  // ==== cleanup ====

  ti::delete_issuer(String::from("tiRev00000000001"))
    .await
    .unwrap();
  query::encryption_key::update_encryption_key(set_default_key(
    &previous_default.id,
    true,
  ))
  .await
  .unwrap();
  query::encryption_key::update_encryption_key(set_app_key(
    &k2.id, false,
  ))
  .await
  .unwrap();

  // An in_cluster issuer stores no credential, so unlike the direct
  // one refused above it needs no app key.
  ti::create_issuer(in_cluster_issuer("tiRev00000000002"))
    .await
    .unwrap();
  let records = tiq::list_trusted_issuer_records().await.unwrap();
  let record = records
    .iter()
    .find(|record| record.issuer_id == "tiRev00000000002")
    .unwrap();
  assert!(!record.secret_set);
  assert!(record.encryption_key.is_none());
  ti::delete_issuer(String::from("tiRev00000000002"))
    .await
    .unwrap();

  // ==== reviews through a device ====

  fn device_issuer(id: &str, device: &str) -> TrustedIssuer {
    let mut issuer = review_issuer(id, "", "");
    issuer.keys = TrustedIssuerKeys::TokenReview(TokenReviewConfig {
      device: String::from(device),
      ..Default::default()
    });
    issuer
  }

  /// Registers a fake device connection for `record` in the ws
  /// registry: a spawned "periphery" (or application loader, with
  /// `agent`) records every request Core sends it and answers each
  /// with the next scripted status and JSON body.
  fn connect_fake_device(
    record: cicada_client::entities::device::DeviceRecord,
    agent: Option<&str>,
    answers: Vec<(u16, String)>,
  ) -> (
    Arc<crate::ws::registry::DeviceConnection>,
    Arc<Mutex<Vec<serde_json::Value>>>,
  ) {
    let (outbound, mut rx) = tokio::sync::mpsc::channel(8);
    let conn = crate::ws::registry::DeviceConnection::new(
      record,
      String::from("token-review-reviewer-pk"),
      None,
      TEST_IP,
      String::from("0.26.0"),
      agent.map(String::from),
      Vec::new(),
      crate::ws::registry::Interest::default(),
      outbound,
    );
    let seen: Arc<Mutex<Vec<serde_json::Value>>> = Arc::default();
    let requests = seen.clone();
    let answering = conn.clone();
    tokio::spawn(async move {
      let mut answers = answers.into_iter();
      while let Some(frame) = rx.recv().await {
        let CoreWsFrame::Request(sent) = frame else {
          continue;
        };
        requests
          .lock()
          .unwrap()
          .push(serde_json::from_str(sent.request.get()).unwrap());
        let Some((status, body)) = answers.next() else {
          break;
        };
        answering.answer_request(WsResponse {
          id: sent.id,
          status,
          body: serde_json::value::RawValue::from_string(body)
            .unwrap(),
        });
      }
    });
    crate::ws::registry::insert(conn.clone());
    (conn, seen)
  }

  // Failures count against the per-ip exchange rate limit, so each
  // attempt below is its own caller.
  let verify_from = |last: u8| {
    let token = pod_jwt();
    let ip =
      std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, last));
    async move {
      verify_workload_token(
        &crate::auth::CicadaAuthImpl,
        ip,
        &token,
        |_, _| true,
      )
      .await
    }
  };

  // An issuer may only name a device row that exists, and by id (a
  // name never resolves): create and update are refused (400),
  // naming the problem.
  let reviewer = query::device::create_device(CreateDevice {
    name: String::from("token-review-reviewer"),
    public_keys: vec![test_public_key("token-review-reviewer")],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  })
  .await
  .unwrap();
  let no_such_device = DeviceId::from_u128(4242).0;
  for unknown in ["token-review-reviewer", no_such_device.as_str()] {
    let refused =
      ti::create_issuer(device_issuer("tiRevDev00000001", unknown))
        .await
        .unwrap_err();
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{unknown}");
    assert!(
      format!("{:#}", refused.error)
        .contains("names no known device"),
      "{:#}",
      refused.error
    );
  }
  ti::create_issuer(device_issuer(
    "tiRevDev00000001",
    &reviewer.id.0,
  ))
  .await
  .unwrap();
  let refused = ti::update_issuer(device_issuer(
    "tiRevDev00000001",
    &no_such_device,
  ))
  .await
  .unwrap_err();
  assert_eq!(refused.status, StatusCode::BAD_REQUEST);

  // A review which failed for another reason than the token makes
  // the auth server leave the issuer alone for 30 seconds (503
  // without a review: Core's device review is behind its gate like
  // a cluster's). Saving the issuer through the manage api starts
  // afresh, as this does, and so does the reviewing periphery
  // connecting (below); the cases below each start so, to reach
  // Core's own answer.
  let start_afresh = || {
    mogh_auth_server::provider::workload::evict_verification_keys(
      "tiRevDev00000001",
    )
  };

  /// A periphery's answer to a review, as
  /// [ReviewedKubernetesToken](cicada_client::api::ws::ReviewedKubernetesToken)
  /// serializes it.
  fn reviewed(authenticated: bool, error: &str) -> String {
    serde_json::json!({
      "authenticated": authenticated,
      "username": "system:serviceaccount:ci:runner",
      "audiences": [AUDIENCE],
      "error": error,
    })
    .to_string()
  }

  // An application loader on the device is no reviewer: refused
  // without asking it (503), even with an authenticated answer
  // scripted.
  let (loader, loader_seen) = connect_fake_device(
    reviewer.clone(),
    Some("cicada_loader"),
    vec![(200, reviewed(true, ""))],
  );
  start_afresh();
  let refused = verify_from(2).await.unwrap_err();
  assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
  assert!(loader_seen.lock().unwrap().is_empty(), "never asked");
  crate::ws::registry::remove(&loader);

  // The device exists but is not connected: the issuer is
  // unavailable (503), like an unreachable cluster, and then left
  // alone for 30 seconds...
  start_afresh();
  let offline = verify_from(1).await.unwrap_err();
  assert_eq!(offline.status, StatusCode::SERVICE_UNAVAILABLE);

  // ...until the periphery connects: its connection starts the
  // issuers reviewing through it afresh, so the next exchange is
  // reviewed at once, not 503 for the rest of the 30 seconds. Core
  // sends the token and the issuer's audiences, and an
  // authenticated answer completes the exchange like a direct
  // cluster's.
  let (_, seen) = connect_fake_device(
    reviewer.clone(),
    None,
    vec![
      (200, reviewed(true, "")),
      (200, reviewed(false, "token expired\nby the cluster")),
      (404, String::from("{}")),
      (
        502,
        serde_json::json!({ "error": "no cluster" }).to_string(),
      ),
      (200, String::from(r#"{"unrelated":true}"#)),
    ],
  );
  let verified = verify_from(3).await.unwrap();
  assert_eq!(verified.rule.name, "Pods");
  assert_eq!(
    verified.claims["sub"],
    "system:serviceaccount:ci:runner"
  );
  {
    let seen = seen.lock().unwrap();
    let request = seen.first().unwrap();
    assert_eq!(request["type"], "ReviewKubernetesToken");
    assert_eq!(
      request["params"]["audiences"],
      serde_json::json!([AUDIENCE])
    );
    assert!(
      request["params"]["token"]
        .as_str()
        .unwrap()
        .ends_with(".c2lnbmF0dXJl"),
      "the reviewed token travels whole"
    );
  }

  // The cluster not authenticating the token is the token's fault
  // (400), carrying the cluster's error escaped, so it cannot forge
  // log lines.
  let rejected = verify_from(4).await.unwrap_err();
  assert_eq!(rejected.status, StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", rejected.error)
      .contains("token expired\\nby the cluster"),
    "{:#}",
    rejected.error
  );

  // A periphery too old to serve reviews (404), a failed review
  // (the periphery's 502) and an answer that does not parse all
  // leave the issuer unavailable, never a refusal of the token.
  for (case, last) in
    [("too old", 5), ("failed review", 6), ("unparsable", 7)]
  {
    start_afresh();
    let unavailable = verify_from(last).await.unwrap_err();
    assert_eq!(
      unavailable.status,
      StatusCode::SERVICE_UNAVAILABLE,
      "{case}"
    );
  }

  // Another device connecting starts nothing afresh: the issuer
  // stays left alone after the failed review, its periphery not
  // asked.
  let other = cicada_client::entities::device::DeviceRecord {
    id: DeviceId::from_u128(4243),
    ..reviewer.clone()
  };
  let (other, _) = connect_fake_device(other, None, Vec::new());
  let asked = seen.lock().unwrap().len();
  let gated = verify_from(10).await.unwrap_err();
  assert_eq!(gated.status, StatusCode::SERVICE_UNAVAILABLE);
  assert_eq!(seen.lock().unwrap().len(), asked, "left alone");
  crate::ws::registry::remove(&other);

  // A registered connection that can take no request (its channel
  // gone) is unavailable at once, not after the answer timeout.
  let (outbound, rx) = tokio::sync::mpsc::channel(8);
  drop(rx);
  let dead = crate::ws::registry::DeviceConnection::new(
    reviewer.clone(),
    String::from("token-review-reviewer-pk"),
    None,
    TEST_IP,
    String::from("0.26.0"),
    None,
    Vec::new(),
    crate::ws::registry::Interest::default(),
    outbound,
  );
  crate::ws::registry::insert(dead.clone());
  start_afresh();
  let unavailable = verify_from(8).await.unwrap_err();
  assert_eq!(unavailable.status, StatusCode::SERVICE_UNAVAILABLE);
  crate::ws::registry::remove(&dead);

  // An id decodes in any letter case. An issuer naming the device
  // so is stored with the device's own id, under which its
  // connection is registered, and reviews through it; a review
  // through an id spelled otherwise (an issuer of the Core config)
  // finds the connection all the same.
  let recased =
    format!("dev_{}", reviewer.id.0["dev_".len()..].to_uppercase());
  assert_ne!(recased, reviewer.id.0);
  ti::update_issuer(device_issuer("tiRevDev00000001", &recased))
    .await
    .unwrap();
  let stored = tiq::find_stored_trusted_issuer("tiRevDev00000001")
    .await
    .unwrap()
    .unwrap();
  let TrustedIssuerKeys::TokenReview(config) = stored.issuer.keys
  else {
    panic!("the issuer reviews tokens");
  };
  assert_eq!(config.device, reviewer.id.0);
  let (connected, seen) = connect_fake_device(
    reviewer.clone(),
    None,
    vec![(200, reviewed(true, "")), (200, reviewed(true, ""))],
  );
  start_afresh();
  verify_from(9).await.unwrap();
  ti::review_through_device(
    &device_issuer("tiRevDev00000001", &recased),
    &recased,
    &pod_jwt(),
  )
  .await
  .unwrap();
  assert_eq!(seen.lock().unwrap().len(), 2);
  crate::ws::registry::remove(&connected);

  ti::delete_issuer(String::from("tiRevDev00000001"))
    .await
    .unwrap();

  // Core reviews through devices, so the auth server's manage api
  // takes an issuer naming one (it refuses it, 400, for an app
  // without review devices).
  let created = mogh_auth_server::api::manage::issuer::create_issuer(
    &crate::auth::CicadaAuthImpl,
    &issuer_admin,
    device_issuer("tiRevDev00000002", &reviewer.id.0),
  )
  .await
  .unwrap();
  ti::delete_issuer(created.issuer.id).await.unwrap();

  query::device::delete_device(reviewer.id.0.clone())
    .await
    .unwrap();

  // ==== a review device's keys are an admin's ====

  // Whoever connects as a review device answers the reviews of
  // every token of its issuer, and so vouches for every rule of it,
  // whatever the device's own groups grant: a non-admin's write
  // changing who can connect as it is refused (403, saying why),
  // while the same holder still manages any other device, an admin
  // the review device, and the device rotates its own keys.
  {
    use cicada_client::{
      api::write::{
        AddDevicePublicKey, BatchDeleteDevices, CreateRecoveryKey,
        DeleteDevice, RecoverDevice, UpdateDevice,
      },
      entities::capability::Capability,
    };

    use crate::auth::middleware::Client;

    let device_in = |name: &str| CreateDevice {
      name: String::from(name),
      public_keys: vec![test_public_key(name)],
      enabled: true,
      groups: vec![String::from("tr-reviewers")],
      cidr_whitelist: Vec::new(),
      key_max_age_secs: 0,
      delete_after_disconnect_secs: 0,
    };
    let new_keys = |id: &DeviceId, key: &str| UpdateDevice {
      id: id.clone(),
      name: None,
      public_keys: Some(vec![test_public_key(key)]),
      enabled: None,
      groups: None,
      cidr_whitelist: None,
      key_max_age_secs: None,
      delete_after_disconnect_secs: None,
    };
    let recovery_key = |id: &DeviceId| CreateRecoveryKey {
      device: id.clone(),
      expires: 0,
    };
    let refused = |result: mogh_error::Result<()>, case: &str| {
      let e = result.unwrap_err();
      assert_eq!(e.status, StatusCode::FORBIDDEN, "{case}");
      assert!(
        format!("{:#}", e.error)
          .contains("vouches for every rule of that issuer"),
        "{case}: {:#}",
        e.error
      );
    };
    let keys_of =
      |device: &cicada_client::entities::device::DeviceRecord| {
        device
          .public_keys
          .iter()
          .map(|key| key.public_key.clone())
          .collect::<Vec<_>>()
      };

    let guarded =
      query::device::create_device(device_in("tr-guarded-reviewer"))
        .await
        .unwrap();
    let bystander =
      query::device::create_device(device_in("tr-guarded-bystander"))
        .await
        .unwrap();
    // `device:credential`, `device:delete` and `device:update` on the
    // devices' group, which grants nothing (the subset rule passes).
    grant(
      "tr-device-keys",
      &["tr-device-keys"],
      &[],
      &[
        Capability::DeviceCredential,
        Capability::DeviceDelete,
        Capability::DeviceUpdate,
      ],
      &[],
      &[],
      &[],
      &["tr-reviewers"],
    )
    .await;
    let manager = write_args(
      user_client(
        "tr-device-manager",
        false,
        vec![String::from("tr-device-keys")],
      )
      .await,
    );
    let admin = write_args(admin_client("tr-device-admin").await);

    // Minted by the manager while the device reviews nothing yet.
    let early = recovery_key(&guarded.id)
      .resolve(&manager)
      .await
      .unwrap()
      .created;
    // Unchanged from here on: the recovery key the admin mints below
    // is younger than the issuer's row.
    ti::create_issuer(device_issuer(
      "tiRevDev00000003",
      &guarded.id.0,
    ))
    .await
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;

    refused(
      new_keys(&guarded.id, "tr-guarded-taken")
        .resolve(&manager)
        .await
        .map(|_| ()),
      "new public keys",
    );
    refused(
      recovery_key(&guarded.id)
        .resolve(&manager)
        .await
        .map(|_| ()),
      "a recovery key",
    );
    refused(
      DeleteDevice {
        id: guarded.id.clone(),
      }
      .resolve(&manager)
      .await
      .map(|_| ()),
      "a delete",
    );
    // The recovery key from before the device became a review
    // device recovers it no more, and stays unused.
    refused(
      RecoverDevice {
        public_key: test_public_key("tr-guarded-taken"),
      }
      .resolve(&write_args(Client::RecoveryKey(
        early.clone(),
        Box::new(guarded.clone()),
      )))
      .await
      .map(|_| ()),
      "a recovery with a key from before",
    );
    let listed = query::recovery_key::list_recovery_keys(&guarded.id)
      .await
      .unwrap();
    assert!(listed.iter().any(|key| {
      key.id.0 == early.id.0 && key.consumed_at.is_none()
    }));
    // The batch leaves it out, like whatever else a caller may not
    // delete, and deletes the rest.
    let other =
      query::device::create_device(device_in("tr-guarded-other"))
        .await
        .unwrap();
    let deleted = BatchDeleteDevices {
      ids: vec![guarded.id.clone(), other.id.clone()],
    }
    .resolve(&manager)
    .await
    .unwrap();
    assert_eq!(
      deleted
        .iter()
        .map(|device| device.id.0.as_str())
        .collect::<Vec<_>>(),
      [other.id.0.as_str()]
    );
    let guarded_now =
      query::device::get_device(&guarded.id.0).await.unwrap();
    assert_eq!(
      keys_of(&guarded_now),
      [test_public_key("tr-guarded-reviewer")]
    );

    // The same holder still manages another device.
    new_keys(&bystander.id, "tr-guarded-bystander-2")
      .resolve(&manager)
      .await
      .unwrap();
    recovery_key(&bystander.id).resolve(&manager).await.unwrap();

    // Having Core delete the review device once it is gone a while
    // is a delete by proxy (D-C2): an admin's too. The value re-sent
    // unchanged and the other settings stay the holder's; another
    // device's is.
    let settings = |id: &DeviceId| UpdateDevice {
      public_keys: None,
      ..new_keys(id, "unused")
    };
    refused(
      UpdateDevice {
        delete_after_disconnect_secs: Some(600),
        ..settings(&guarded.id)
      }
      .resolve(&manager)
      .await
      .map(|_| ()),
      "delete_after_disconnect_secs",
    );
    let kept = UpdateDevice {
      delete_after_disconnect_secs: Some(0),
      key_max_age_secs: Some(3600),
      ..settings(&guarded.id)
    }
    .resolve(&manager)
    .await
    .unwrap();
    assert_eq!(
      (kept.delete_after_disconnect_secs, kept.key_max_age_secs),
      (0, 3600)
    );
    UpdateDevice {
      delete_after_disconnect_secs: Some(600),
      ..settings(&bystander.id)
    }
    .resolve(&manager)
    .await
    .unwrap();
    let set = UpdateDevice {
      delete_after_disconnect_secs: Some(600),
      ..settings(&guarded.id)
    }
    .resolve(&admin)
    .await
    .unwrap();
    assert_eq!(set.delete_after_disconnect_secs, 600);
    UpdateDevice {
      delete_after_disconnect_secs: Some(0),
      ..settings(&guarded.id)
    }
    .resolve(&admin)
    .await
    .unwrap();

    // The device rotates its own keys.
    AddDevicePublicKey {
      public_key: test_public_key("tr-guarded-rotated"),
    }
    .resolve(&write_args(Client::Device(guarded_now.clone())))
    .await
    .unwrap();

    // An admin sets its keys, and mints a recovery key which
    // recovers it.
    new_keys(&guarded.id, "tr-guarded-admin")
      .resolve(&admin)
      .await
      .unwrap();
    let minted = recovery_key(&guarded.id)
      .resolve(&admin)
      .await
      .unwrap()
      .created;
    let recovered = RecoverDevice {
      public_key: test_public_key("tr-guarded-recovered"),
    }
    .resolve(&write_args(Client::RecoveryKey(
      minted,
      Box::new(guarded.clone()),
    )))
    .await
    .unwrap();
    assert_eq!(
      keys_of(&recovered),
      [test_public_key("tr-guarded-recovered")]
    );

    // No issuer names it any more: the device is the manager's
    // again, like any other.
    ti::delete_issuer(String::from("tiRevDev00000003"))
      .await
      .unwrap();
    DeleteDevice {
      id: guarded.id.clone(),
    }
    .resolve(&manager)
    .await
    .unwrap();
    // Once the other device reviews, its delete is the admin's.
    ti::create_issuer(device_issuer(
      "tiRevDev00000004",
      &bystander.id.0,
    ))
    .await
    .unwrap();
    refused(
      DeleteDevice {
        id: bystander.id.clone(),
      }
      .resolve(&manager)
      .await
      .map(|_| ()),
      "a delete of the other device once it reviews",
    );
    DeleteDevice {
      id: bystander.id.clone(),
    }
    .resolve(&admin)
    .await
    .unwrap();
    ti::delete_issuer(String::from("tiRevDev00000004"))
      .await
      .unwrap();
  }
}
