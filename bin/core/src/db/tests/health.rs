//! GetHealth: what needs attention, each family within what the
//! caller's listings show it.

use cicada_client::{
  api::read::{
    GetHealth, HealthIssue, HealthIssueKind, HealthSeverity,
  },
  entities::{
    capability::Capability, onboarding_key::OnboardingKeyRecord,
  },
};
use mogh_resolver::Resolve as _;

use super::*;
use crate::auth::middleware::Client;

/// The client's issues about the given entities, as GetHealth
/// orders them: the other suites leave issues of their own behind.
async fn issues_about(
  client: &Client,
  ids: &[&str],
) -> Vec<HealthIssue> {
  GetHealth {}
    .resolve(&read_args(client.clone()))
    .await
    .unwrap()
    .into_iter()
    .filter(|issue| ids.contains(&issue.id.as_str()))
    .collect()
}

/// An issue as (kind, id), for comparisons.
fn shown(issues: &[HealthIssue]) -> Vec<(HealthIssueKind, String)> {
  issues
    .iter()
    .map(|issue| (issue.kind, issue.id.clone()))
    .collect()
}

/// An enabled onboarding key of `groups`, with a key pair, expiring
/// `expires_in_secs` from now (None: never).
async fn onboarding_key(
  name: &str,
  enabled: bool,
  expires_in_secs: Option<i64>,
  groups: &[&str],
) -> OnboardingKeyRecord {
  query::onboarding_key::create_onboarding_key(
    query::onboarding_key::CreateOnboardingKeyQuery {
      name: String::from(name),
      public_key: Some(test_public_key(name)),
      post_quantum: None,
      issuer_id: None,
      rule_id: None,
      enabled,
      expires_at: expires_in_secs.map(|secs| {
        chrono::Utc::now() + chrono::Duration::seconds(secs)
      }),
      groups: Some(groups.iter().map(|g| String::from(*g)).collect()),
      cidr_whitelist: Vec::new(),
      device_key_max_age_secs: 0,
      device_delete_after_disconnect_secs: 0,
    },
  )
  .await
  .unwrap()
}

/// Every issue kind but the app key's (its own suite moves app
/// secrets), each on a fixture of its own, for an admin; a member
/// gets those of its listings alone: no filesystem, environment or
/// onboarding key outside its grants, and no conversion count
/// without `encryption_key:read`.
pub(super) async fn health_suite() {
  let admin = admin_client("health-admin").await;

  // A Memory key not loaded (as after a restart): data under it
  // reads as absent.
  let cold = seeded_memory_key("health-cold-key", 62).await;
  crate::encryption::encryption_keys().remove(&cold.id.0);
  // A loaded key whose cipher change is unfinished, holding a file
  // and a secret: placeholder envelopes, whose nonces match no
  // cipher, so both count as unconverted.
  let data_key = seeded_memory_key("health-data-key", 61).await;
  // A filesystem whose last sync failed (a real sync needs a
  // provider: the outcome is planted).
  let failing = filesystem("health-failing-fs").await;
  sqlx::query(
    "UPDATE filesystems SET last_error = 'remote unreachable'
     WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&failing.id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  // A filesystem without a key, holding a file under one: it awaits
  // a rotation.
  let rotating = filesystem("health-rotating-fs").await;
  let file = node(&rotating.id, 1, "file.txt", NodeKind::File).await;
  query::node::update_node_data_on(
    crate::db::pool(),
    file.id.clone(),
    data_key.id.clone(),
    encrypted_data("health-file"),
    4,
  )
  .await
  .unwrap();
  // The same for an environment and its secret.
  let environment_id = environment("health-env").await;
  let secret = query::secret::create_secret_without_data(
    query::secret::CreateSecretQuery {
      checkpoint_retention: None,
      name: String::from("HEALTH_SECRET"),
      environment: environment_id.clone(),
      description: String::new(),
    },
  )
  .await
  .unwrap();
  query::secret::update_secret_data(
    secret.id.clone(),
    data_key.id.clone(),
    encrypted_data("health-secret"),
  )
  .await
  .unwrap();
  sqlx::query(
    "UPDATE encryption_keys SET cipher_pending = TRUE WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&data_key.id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  // Onboarding keys: one expired and one expiring soon, each in a
  // group of its own; one expiring later, a disabled expired one,
  // and one that never expires, none of which need attention.
  let expired = onboarding_key(
    "health-expired",
    true,
    Some(-3600),
    &["health-ops"],
  )
  .await;
  let expiring = onboarding_key(
    "health-expiring",
    true,
    Some(2 * 24 * 3600),
    &["health-prod"],
  )
  .await;
  let later = onboarding_key(
    "health-later",
    true,
    Some(30 * 24 * 3600),
    &["health-ops"],
  )
  .await;
  let disabled = onboarding_key(
    "health-disabled",
    false,
    Some(-3600),
    &["health-ops"],
  )
  .await;
  let never =
    onboarding_key("health-never", true, None, &["health-ops"]).await;
  let ids = [
    cold.id.0.as_str(),
    data_key.id.0.as_str(),
    failing.id.0.as_str(),
    rotating.id.0.as_str(),
    environment_id.0.as_str(),
    expired.id.0.as_str(),
    expiring.id.0.as_str(),
    later.id.0.as_str(),
    disabled.id.0.as_str(),
    never.id.0.as_str(),
  ];

  // ==== an admin: every issue, critical first ====
  let issues = issues_about(&admin, &ids).await;
  assert_eq!(
    shown(&issues),
    [
      (HealthIssueKind::KeyUninitialized, cold.id.0.clone()),
      (HealthIssueKind::SyncFailed, failing.id.0.clone()),
      (
        HealthIssueKind::CipherConversionIncomplete,
        data_key.id.0.clone()
      ),
      (
        HealthIssueKind::FilesystemRotationIncomplete,
        rotating.id.0.clone()
      ),
      (
        HealthIssueKind::EnvironmentRotationIncomplete,
        environment_id.0.clone()
      ),
      (HealthIssueKind::OnboardingKeyExpired, expired.id.0.clone()),
      (
        HealthIssueKind::OnboardingKeyExpiring,
        expiring.id.0.clone()
      ),
    ]
  );
  let severities = issues
    .iter()
    .map(|issue| issue.severity)
    .collect::<Vec<_>>();
  assert_eq!(
    severities,
    [
      HealthSeverity::Critical,
      HealthSeverity::Critical,
      HealthSeverity::Warning,
      HealthSeverity::Warning,
      HealthSeverity::Warning,
      HealthSeverity::Warning,
      HealthSeverity::Warning,
    ]
  );
  let of =
    |kind| issues.iter().find(|issue| issue.kind == kind).unwrap();
  assert_eq!(of(HealthIssueKind::KeyUninitialized).name, cold.name);
  let sync = of(HealthIssueKind::SyncFailed);
  assert_eq!(sync.name, "health-failing-fs");
  assert_eq!(sync.error.as_deref(), Some("remote unreachable"));
  assert_eq!(
    of(HealthIssueKind::CipherConversionIncomplete).remaining,
    Some(2)
  );
  assert_eq!(
    of(HealthIssueKind::FilesystemRotationIncomplete).remaining,
    Some(1)
  );
  let rotation = of(HealthIssueKind::EnvironmentRotationIncomplete);
  assert_eq!(rotation.name, "health-env");
  assert_eq!(rotation.remaining, Some(1));
  assert_eq!(
    of(HealthIssueKind::OnboardingKeyExpired).expires_at,
    expired.expires_at
  );
  assert_eq!(
    of(HealthIssueKind::OnboardingKeyExpiring).expires_at,
    expiring.expires_at
  );

  // ==== a member: within its listings ====
  // The rotating filesystem listed (not the failing one), no
  // environment, every key listed but none read, and the onboarding
  // keys of `health-ops`.
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("health-member-policy"),
    enabled: true,
    groups: Some(vec![String::from("health-member-group")]),
    roles: None,
    capabilities: Some(vec![
      Capability::HealthRead,
      Capability::EncryptionKeyList,
      Capability::FilesystemList,
      Capability::OnboardingKeyList,
    ]),
    environments: None,
    filesystems: scope(Some(vec![rotating.id.clone()])),
    encryption_keys: scope_all(),
    providers: Default::default(),
    managed_groups: Some(vec![String::from("health-ops")]),
  })
  .await
  .unwrap();
  let member = user_client(
    "health-member",
    false,
    vec![String::from("health-member-group")],
  )
  .await;
  assert_eq!(
    shown(&issues_about(&member, &ids).await),
    [
      (HealthIssueKind::KeyUninitialized, cold.id.0.clone()),
      (
        HealthIssueKind::FilesystemRotationIncomplete,
        rotating.id.0.clone()
      ),
      (HealthIssueKind::OnboardingKeyExpired, expired.id.0.clone()),
    ]
  );
  // Reading the key shows its conversion.
  let reader = query::policy::create_policy(CreatePolicy {
    name: String::from("health-reader-policy"),
    enabled: true,
    groups: Some(vec![String::from("health-member-group")]),
    roles: None,
    capabilities: Some(vec![Capability::EncryptionKeyRead]),
    environments: None,
    filesystems: None,
    encryption_keys: Some(vec![data_key.id.0.clone()]),
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let member = user_client(
    "health-member-reader",
    false,
    vec![String::from("health-member-group")],
  )
  .await;
  assert!(shown(&issues_about(&member, &ids).await).contains(&(
    HealthIssueKind::CipherConversionIncomplete,
    data_key.id.0.clone()
  )));

  // Cleanup: the conversion flag off (the key suites list every
  // key's state), the fixtures gone.
  sqlx::query(
    "UPDATE encryption_keys SET cipher_pending = FALSE WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&data_key.id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  for policy in [policy, reader] {
    query::policy::delete_policy(policy.id).await.unwrap();
  }
  for key in [expired, expiring, later, disabled, never] {
    query::onboarding_key::delete_onboarding_key(key.id.0)
      .await
      .unwrap();
  }
  purge_fs(&rotating.id).await;
  purge_fs(&failing.id).await;
  purge_env(&environment_id).await;
  for key in [&cold.id, &data_key.id] {
    purge_key(key).await;
  }
}
