use cicada_client::entities::{ClientType, log::LogOperation};
use mogh_auth_server::jsonwebtoken;
use mogh_error::StatusCode;

use super::*;
use crate::db::sql::{id_uuid, query_dyn};

/// Ephemeral devices: a device with a `delete_after_disconnect_secs`
/// (its onboarding key's, or an admin's; 0 or ten minutes at least)
/// is deleted by the sweep once gone that long, counted from its last
/// sign of life (its creation before any) or Core's start, whichever
/// is later; one connected right now is left alone, and so are one
/// with no window and a disabled one (an admin's hold). The delete
/// checks the window again, for a device connected since it was
/// listed. Each deletion is a Delete record of the System actor,
/// naming the device.
pub(super) async fn ephemeral_devices_suite() {
  use crate::ephemeral_devices::sweep;
  use crate::ws::registry::{self, DeviceConnection, Interest};
  use cicada_client::api::write::{CreateDevice, UpdateDevice};
  use cicada_client::entities::device::DeviceId;
  use mogh_resolver::Resolve as _;

  let admin = user_client("ephemeral-admin", true, Vec::new()).await;
  let create = |name: &str, secs: u64| CreateDevice {
    name: String::from(name),
    public_keys: vec![test_public_key(&format!("{name}-pk"))],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: secs,
  };
  let created = async |name: &str, secs: u64| {
    create(name, secs)
      .resolve(&write_args(admin.clone()))
      .await
      .unwrap()
  };

  // ==== validation: 0 or ten minutes at least ====
  let e = create("ephemeral-short", 599)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
  assert_eq!(e.status, StatusCode::BAD_REQUEST, "{}", e.error);
  assert!(format!("{:#}", e.error).contains("ten minutes"), "{e:?}");

  let gone = created("ephemeral-gone", 600).await;
  assert_eq!(gone.delete_after_disconnect_secs, 600);
  let kept = created("ephemeral-kept", 0).await;
  let fresh = created("ephemeral-fresh", 600).await;
  let connected = created("ephemeral-connected", 600).await;
  let never_seen = created("ephemeral-never-seen", 600).await;
  let disabled = created("ephemeral-disabled", 600).await;
  // Created without a key, ahead of its machine.
  let keyless = CreateDevice {
    public_keys: Vec::new(),
    ..create("ephemeral-keyless", 600)
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert!(keyless.public_keys.is_empty());
  UpdateDevice {
    id: disabled.id.clone(),
    name: None,
    public_keys: None,
    enabled: Some(false),
    groups: None,
    cidr_whitelist: None,
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();

  // Moves a time of the device back, and its keys with it: a key
  // newer than that would count as its latest sign of life.
  let backdate = async |id: &DeviceId, column: &str, minutes: i64| {
    for statement in [
      format!(
        "UPDATE devices SET {column} = now() - make_interval(mins => $2::int) \
         WHERE id = $1"
      ),
      String::from(
        "UPDATE device_public_keys \
         SET created_at = now() - make_interval(mins => $2::int) \
         WHERE device_id = $1",
      ),
    ] {
      query_dyn(statement)
        .bind(id_uuid(id).unwrap())
        .bind(minutes)
        .execute(crate::db::pool())
        .await
        .unwrap();
    }
  };
  backdate(&gone.id, "last_seen_at", 20).await;
  backdate(&kept.id, "last_seen_at", 20).await;
  backdate(&fresh.id, "last_seen_at", 1).await;
  backdate(&connected.id, "last_seen_at", 20).await;
  // Never connected since it was created.
  backdate(&never_seen.id, "created_at", 20).await;
  backdate(&disabled.id, "last_seen_at", 20).await;
  backdate(&keyless.id, "created_at", 20).await;
  let conn = DeviceConnection::new(
    connected.clone(),
    test_public_key("ephemeral-connected-pk"),
    None,
    TEST_IP,
    String::from("9.9.9"),
    None,
    Vec::new(),
    Interest::default(),
    tokio::sync::mpsc::channel(1).0,
  );
  registry::insert(conn.clone());

  // ==== a Core up for a while: the devices' own silence counts ====
  let long_ago = chrono::Utc::now() - chrono::Duration::hours(1);
  assert_eq!(sweep(long_ago).await.unwrap(), 2);
  let exists = async |id: &DeviceId| {
    query::device::find_device(id).await.unwrap().is_some()
  };
  assert!(
    !exists(&gone.id).await,
    "gone ten minutes, over its window"
  );
  assert!(
    !exists(&never_seen.id).await,
    "never seen, created long ago"
  );
  assert!(exists(&kept.id).await, "no window");
  assert!(exists(&fresh.id).await, "within its window");
  assert!(exists(&connected.id).await, "connected");
  assert!(exists(&disabled.id).await, "disabled: an admin's hold");
  assert!(
    exists(&keyless.id).await,
    "without a key: never there to be gone"
  );
  // Nothing more to do on a second pass.
  assert_eq!(sweep(long_ago).await.unwrap(), 0);

  // ==== a device without a key counts from its first key ====
  // Its machine recovers it long after the device was created, and
  // past the window: the key it registers is new, so the device it
  // just became is not swept away under it.
  let recovery = query::recovery_key::create_recovery_key(
    query::recovery_key::CreateRecoveryKeyQuery {
      device_id: id_uuid(&keyless.id).unwrap(),
      public_key: test_public_key("ephemeral-keyless-recovery"),
      post_quantum: String::from(
        "ephemeral-keyless-recovery-fingerprint",
      ),
      expires_at: None,
    },
  )
  .await
  .unwrap();
  let recovered = query::device::recover_device(
    id_uuid(&recovery.id).unwrap(),
    &test_public_key("ephemeral-keyless-pk"),
  )
  .await
  .unwrap();
  assert_eq!(recovered.public_keys.len(), 1);
  // No frame of the device: it was not seen, its key is new.
  assert!(recovered.last_seen_at.is_none());
  assert_eq!(sweep(long_ago).await.unwrap(), 0);
  assert!(exists(&keyless.id).await, "recovered a moment ago");
  // With a key it is gone like any other, once the key is as old
  // as its window and nothing was seen of it.
  backdate(&keyless.id, "created_at", 20).await;
  assert!(
    query::device::delete_device_if_due(&keyless.id, long_ago)
      .await
      .unwrap()
      .is_some()
  );
  assert!(!exists(&keyless.id).await);
  // The same for a first key a manager sets (UpdateDevice).
  let keyed_later = CreateDevice {
    public_keys: Vec::new(),
    ..create("ephemeral-keyed-later", 600)
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  backdate(&keyed_later.id, "created_at", 20).await;
  UpdateDevice {
    id: keyed_later.id.clone(),
    name: None,
    public_keys: Some(vec![test_public_key(
      "ephemeral-keyed-later-pk",
    )]),
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    key_max_age_secs: None,
    delete_after_disconnect_secs: None,
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(sweep(long_ago).await.unwrap(), 0);
  assert!(exists(&keyed_later.id).await, "its key is new");
  query::device::delete_device(keyed_later.id.0)
    .await
    .unwrap();

  // ==== a Core just started counts from its start ====
  backdate(&fresh.id, "last_seen_at", 20).await;
  assert_eq!(sweep(chrono::Utc::now()).await.unwrap(), 0);
  assert!(exists(&fresh.id).await);
  // The delete checks the window itself: a device seen since it was
  // listed (it connected) is not due anymore.
  backdate(&fresh.id, "last_seen_at", 1).await;
  assert!(
    query::device::delete_device_if_due(&fresh.id, long_ago)
      .await
      .unwrap()
      .is_none()
  );
  assert!(exists(&fresh.id).await);
  backdate(&fresh.id, "last_seen_at", 20).await;
  assert_eq!(sweep(long_ago).await.unwrap(), 1);
  assert!(!exists(&fresh.id).await);

  // ==== the window is set and validated on an update ====
  let update = |id: &DeviceId, secs: u64| UpdateDevice {
    id: id.clone(),
    name: None,
    public_keys: None,
    enabled: None,
    groups: None,
    cidr_whitelist: None,
    key_max_age_secs: None,
    delete_after_disconnect_secs: Some(secs),
  };
  let e = update(&kept.id, 60)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
  assert_eq!(e.status, StatusCode::BAD_REQUEST, "{}", e.error);
  let updated = update(&kept.id, 900)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert_eq!(updated.delete_after_disconnect_secs, 900);

  // ==== each deletion is a record of Core's own actor ====
  let logs = wait_logs("DeleteEphemeralDevice", 3).await;
  assert_eq!(logs.len(), 3, "{logs:?}");
  for log in &logs {
    assert_eq!(log.actor.kind, ClientType::System);
    assert_eq!(log.operation, LogOperation::Delete);
  }
  // Each names its device (the row is gone when the record is
  // written, so the name is given, not looked up).
  let targets = logs
    .iter()
    .filter_map(|log| {
      let target = log.target.as_ref()?;
      Some((target.id.clone(), target.name.clone()))
    })
    .collect::<Vec<_>>();
  for device in [&gone, &never_seen, &fresh] {
    assert!(
      targets.contains(&(
        Some(device.id.0.clone()),
        Some(device.name.clone())
      )),
      "{targets:?}"
    );
  }

  // Cleanup.
  registry::remove(&conn);
  for device in [kept, connected, disabled] {
    query::device::delete_device(device.id.0).await.unwrap();
  }
}

/// Onboarding with a platform token: an onboarding key bound to a
/// trusted issuer rule holds no key pair; a token the issuer's keys
/// verify and the rule matches is that key (its groups, whitelist and
/// lifetimes), among the rules keys are bound to only, so an earlier
/// rule without a key never shadows one, while a disabled key still
/// claims its rule (no falling through to a later one). The key's
/// state and the token's own problems are refused as a key pair's
/// would be, and one key per rule.
pub(super) async fn onboarding_tokens_suite() {
  use crate::auth::{
    middleware::Client, onboarding_token, trusted_issuer as ti,
  };
  use cicada_client::api::write::{
    CreateDevice, CreateOnboardingKey, UpdateOnboardingKey,
  };
  use mogh_auth_client::config::{
    TrustedIssuer, TrustedIssuerKeys, WorkloadClaim, WorkloadRule,
  };
  use mogh_resolver::Resolve as _;
  use std::net::{IpAddr, Ipv4Addr};

  const ISSUER: &str = "https://kubernetes.onbtok.example";
  const AUDIENCE: &str = "https://cicada.example.com";
  const KID: &str = "onbtok-k1";
  let admin = user_client("onbtok-admin", true, Vec::new()).await;
  // Every ip of its own: the failures count against the token
  // exchange rate limit of the ip.
  let ip = |n: u8| IpAddr::V4(Ipv4Addr::new(10, 7, 7, n));

  // ==== an issuer publishing an Ed25519 key ====
  let signer = TestSigner::generate(KID);
  let rule = |id: &str, subject: &str| WorkloadRule {
    id: String::from(id),
    name: format!("Rule {id}"),
    enabled: true,
    claims: vec![WorkloadClaim {
      claim: String::from("sub"),
      pattern: String::from(subject),
    }],
    groups: Vec::new(),
    admin: false,
    token_ttl_secs: 900,
  };
  ti::create_issuer(TrustedIssuer {
    id: String::from("onbtok-cluster"),
    name: String::from("Onboarding token cluster"),
    enabled: true,
    issuer: String::from(ISSUER),
    keys: TrustedIssuerKeys::Static(signer.jwks()),
    audiences: vec![String::from(AUDIENCE)],
    max_token_age_secs: 0,
    rules: vec![
      // First, matching every service account: no key is bound to
      // it, so it never takes an onboarding.
      rule("onbtok-any", "system:serviceaccount:*"),
      rule(
        "onbtok-periphery",
        "system:serviceaccount:apps:periphery",
      ),
      rule("onbtok-ci", "system:serviceaccount:ci:*"),
      // Also matching the periphery pods, after their own rule.
      rule("onbtok-apps", "system:serviceaccount:apps:*"),
    ],
  })
  .await
  .unwrap();
  let token = |subject: &str, audience: &str, expires_in: i64| {
    signer.token(ISSUER, subject, audience, expires_in)
  };

  // ==== a key bound to a rule ====
  let create =
    |name: &str, issuer: Option<&str>, rule: Option<&str>| {
      CreateOnboardingKey {
        name: String::from(name),
        private_key: None,
        enabled: true,
        expires: 0,
        device_key_max_age_secs: 0,
        device_delete_after_disconnect_secs: 900,
        issuer_id: issuer.map(String::from),
        rule_id: rule.map(String::from),
        groups: Some(vec![String::from("k8s")]),
        cidr_whitelist: None,
      }
    };
  let bound = create(
    "onbtok-pods",
    Some("onbtok-cluster"),
    Some("onbtok-periphery"),
  )
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(bound.private_key, "", "no key pair to hand out");
  assert_eq!(bound.created.public_key, "");
  assert_eq!(bound.created.issuer_id, "onbtok-cluster");
  assert_eq!(bound.created.rule_id, "onbtok-periphery");
  assert_eq!(bound.created.device_delete_after_disconnect_secs, 900);

  // Refused: one of the pair, a key pair with it, a rule or an
  // issuer which is not there, a second key on the rule.
  let refused = async |request: CreateOnboardingKey, text: &str| {
    let e = request
      .resolve(&write_args(admin.clone()))
      .await
      .unwrap_err();
    assert_eq!(e.status, StatusCode::BAD_REQUEST, "{}", e.error);
    assert!(format!("{:#}", e.error).contains(text), "{:#}", e.error);
  };
  refused(
    create("onbtok-half", Some("onbtok-cluster"), None),
    "issuer_id without rule_id",
  )
  .await;
  refused(
    CreateOnboardingKey {
      private_key: Some(String::from(
        "O_0123456789012345678901234567_O",
      )),
      ..create(
        "onbtok-both",
        Some("onbtok-cluster"),
        Some("onbtok-ci"),
      )
    },
    "holds no key pair",
  )
  .await;
  refused(
    create(
      "onbtok-no-rule",
      Some("onbtok-cluster"),
      Some("onbtok-nope"),
    ),
    "has no rule with the id",
  )
  .await;

  // The issuer may be left out: the rule names it.
  let inferred = create("onbtok-inferred", None, Some("onbtok-apps"))
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert_eq!(inferred.created.issuer_id, "onbtok-cluster");
  assert_eq!(inferred.created.rule_id, "onbtok-apps");
  refused(
    create("onbtok-no-issuer", None, Some("onbtok-nope")),
    "No trusted issuer has a rule with the id",
  )
  .await;
  // A rule id on several issuers (the api generates them, this
  // suite writes the table): named, and takes an issuer_id.
  ti::create_issuer(TrustedIssuer {
    id: String::from("onbtok-twin"),
    name: String::from("Onboarding token twin"),
    enabled: true,
    issuer: String::from("https://onbtok-twin.invalid"),
    keys: TrustedIssuerKeys::Discovery {},
    audiences: vec![String::from(AUDIENCE)],
    max_token_age_secs: 0,
    rules: vec![rule("onbtok-apps", "system:serviceaccount:twin:*")],
  })
  .await
  .unwrap();
  refused(
    create("onbtok-twins", None, Some("onbtok-apps")),
    "several trusted issuers",
  )
  .await;
  let twin = create(
    "onbtok-twin-key",
    Some("onbtok-twin"),
    Some("onbtok-apps"),
  )
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(twin.created.issuer_id, "onbtok-twin");
  ti::delete_issuer(String::from("onbtok-twin"))
    .await
    .unwrap();
  for key in [&inferred.created.id, &twin.created.id] {
    query::onboarding_key::delete_onboarding_key(key.0.clone())
      .await
      .unwrap();
  }
  refused(
    create(
      "onbtok-no-issuer",
      Some("onbtok-elsewhere"),
      Some("onbtok-ci"),
    ),
    "No trusted issuer has the id",
  )
  .await;
  refused(
    CreateOnboardingKey {
      device_delete_after_disconnect_secs: 599,
      ..create("onbtok-window", None, None)
    },
    "ten minutes",
  )
  .await;
  // One key per rule: the dispatcher maps the unique violation to a
  // 409 naming the rule, not the key's name.
  let e = crate::api::write::dispatch(
    crate::api::write::WriteRequest::CreateOnboardingKey(create(
      "onbtok-twice",
      Some("onbtok-cluster"),
      Some("onbtok-periphery"),
    )),
    admin.clone(),
    TEST_IP,
    None,
    None,
    None,
    None,
  )
  .await
  .unwrap_err();
  assert_eq!(e.status, StatusCode::CONFLICT, "{}", e.error);
  assert!(
    format!("{:#}", e.error)
      .contains("already bound to this trusted issuer rule"),
    "{:#}",
    e.error
  );

  // ==== admins list the rules by id and name, the bound key marked ====
  {
    use cicada_client::api::read::ListTrustedIssuerRules;
    let rules = ListTrustedIssuerRules {}
      .resolve(&read_args(admin.clone()))
      .await
      .unwrap();
    let ours = rules
      .iter()
      .filter(|item| item.issuer_id == "onbtok-cluster")
      .collect::<Vec<_>>();
    assert_eq!(
      ours
        .iter()
        .map(|item| item.rule_id.as_str())
        .collect::<Vec<_>>(),
      ["onbtok-any", "onbtok-periphery", "onbtok-ci", "onbtok-apps"]
    );
    let periphery = ours
      .iter()
      .find(|item| item.rule_id == "onbtok-periphery")
      .unwrap();
    assert_eq!(periphery.issuer_name, "Onboarding token cluster");
    assert_eq!(periphery.rule_name, "Rule onbtok-periphery");
    assert!(periphery.issuer_enabled && periphery.rule_enabled);
    assert_eq!(
      periphery.onboarding_key_id.as_ref().map(|id| id.0.as_str()),
      Some(bound.created.id.0.as_str())
    );
    assert_eq!(
      periphery.onboarding_key_name.as_deref(),
      Some("onbtok-pods")
    );
    assert!(periphery.bound);
    assert!(
      ours
        .iter()
        .filter(|item| item.rule_id != "onbtok-periphery")
        .all(|item| !item.bound && item.onboarding_key_id.is_none())
    );
    // Not for everyone: a client without `onboarding_key:list` is
    // refused.
    let user = user_client("onbtok-user", false, Vec::new()).await;
    let e = ListTrustedIssuerRules {}
      .resolve(&read_args(user))
      .await
      .unwrap_err();
    assert_eq!(e.status, StatusCode::FORBIDDEN, "{}", e.error);
    // `onboarding_key:list` lists them, the bound key named only
    // where it reaches the key: a lister managing `k8s` (the key's
    // group) sees it, one managing another group sees the rule
    // taken and nothing of the key.
    let member = async |name: &str, capability, group: &str| {
      let policy = query::policy::create_policy(CreatePolicy {
        name: format!("{name}-policy"),
        enabled: true,
        groups: Some(vec![format!("{name}-group")]),
        roles: None,
        capabilities: Some(vec![capability]),
        environments: None,
        filesystems: None,
        encryption_keys: None,
        providers: Default::default(),
        managed_groups: Some(vec![String::from(group)]),
      })
      .await
      .unwrap();
      let client =
        user_client(name, false, vec![format!("{name}-group")]).await;
      (policy, client)
    };
    let periphery_of = async |client: &Client| {
      ListTrustedIssuerRules {}
        .resolve(&read_args(client.clone()))
        .await
        .unwrap()
        .into_iter()
        .find(|item| {
          item.issuer_id == "onbtok-cluster"
            && item.rule_id == "onbtok-periphery"
        })
        .unwrap()
    };
    let (creator_policy, creator) =
      member("onbtok-creator", Capability::OnboardingKeyList, "k8s")
        .await;
    let seen = periphery_of(&creator).await;
    assert!(seen.bound);
    assert_eq!(
      seen.onboarding_key_id.as_ref().map(|id| id.0.as_str()),
      Some(bound.created.id.0.as_str())
    );
    assert_eq!(
      seen.onboarding_key_name.as_deref(),
      Some("onbtok-pods")
    );
    let (reader_policy, reader) = member(
      "onbtok-reader",
      Capability::OnboardingKeyList,
      "onbtok-elsewhere",
    )
    .await;
    let unseen = periphery_of(&reader).await;
    assert!(unseen.bound);
    assert!(unseen.onboarding_key_id.is_none());
    assert!(unseen.onboarding_key_name.is_none());
    for policy in [creator_policy, reader_policy] {
      query::policy::delete_policy(policy.id).await.unwrap();
    }
  }

  // ==== the token is the key ====
  let auth = onboarding_token::authenticate(
    &token("system:serviceaccount:apps:periphery", AUDIENCE, 600),
    ip(1),
  )
  .await
  .unwrap();
  let Client::OnboardingKey(key) = &auth.client else {
    panic!("not an onboarding key client");
  };
  assert_eq!(key.id.0, bound.created.id.0);
  // And the device it creates is the key's: groups, lifetimes.
  let device = CreateDevice {
    name: String::from("onbtok-pod-1"),
    public_keys: vec![test_public_key("onbtok-pod-1-pk")],
    enabled: true,
    groups: vec![String::from("sneaky")],
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  }
  .resolve(&write_args(auth.client))
  .await
  .unwrap();
  assert_eq!(device.groups, ["k8s"]);
  assert_eq!(device.delete_after_disconnect_secs, 900);

  // ==== the key's whitelist applies to the token's request ====
  let fenced = CreateOnboardingKey {
    cidr_whitelist: Some(vec![String::from("10.7.7.1/32")]),
    ..create(
      "onbtok-fenced",
      Some("onbtok-cluster"),
      Some("onbtok-ci"),
    )
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  let ci = token("system:serviceaccount:ci:runner", AUDIENCE, 600);
  let e = match onboarding_token::authenticate(&ci, ip(20)).await {
    Ok(_) => panic!("accepted from outside the whitelist"),
    Err(e) => e,
  };
  assert_eq!(e.status, StatusCode::FORBIDDEN, "{:#}", e.error);
  assert!(
    onboarding_token::authenticate(&ci, ip(1)).await.is_ok(),
    "from inside the whitelist"
  );
  query::onboarding_key::delete_onboarding_key(
    fenced.created.id.0.clone(),
  )
  .await
  .unwrap();

  // ==== tokens no bound rule takes ====
  let refused_token = async |token: String,
                             ip: IpAddr,
                             status: StatusCode,
                             text: &str| {
    let e = match onboarding_token::authenticate(&token, ip).await {
      Ok(_) => panic!("the token was accepted"),
      Err(e) => e,
    };
    assert_eq!(e.status, status, "{:#}", e.error);
    assert!(format!("{:#}", e.error).contains(text), "{:#}", e.error);
  };
  // Matching the first rule and the ci rule, neither with a key.
  refused_token(
    token("system:serviceaccount:ci:runner", AUDIENCE, 600),
    ip(2),
    StatusCode::BAD_REQUEST,
    "matches none of the rules",
  )
  .await;
  refused_token(
    token(
      "system:serviceaccount:apps:periphery",
      "https://other.example",
      600,
    ),
    ip(3),
    StatusCode::BAD_REQUEST,
    "Onboarding token refused",
  )
  .await;
  refused_token(
    token("system:serviceaccount:apps:periphery", AUDIENCE, -600),
    ip(4),
    StatusCode::BAD_REQUEST,
    "Onboarding token refused",
  )
  .await;
  refused_token(
    String::from("not.a.jwt"),
    ip(5),
    StatusCode::BAD_REQUEST,
    "Onboarding token refused",
  )
  .await;

  // ==== the key's state applies, as a key pair's does ====
  let update = |id: &cicada_client::entities::onboarding_key::OnboardingKeyId| {
    UpdateOnboardingKey {
      id: id.clone(),
      name: None,
      public_key: None,
      enabled: None,
      groups: None,
      cidr_whitelist: None,
      device_key_max_age_secs: None,
      device_delete_after_disconnect_secs: None,
      issuer_id: None,
      rule_id: None,
    }
  };
  UpdateOnboardingKey {
    enabled: Some(false),
    ..update(&bound.created.id)
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  refused_token(
    token("system:serviceaccount:apps:periphery", AUDIENCE, 600),
    ip(6),
    StatusCode::UNAUTHORIZED,
    "Invalid client credentials",
  )
  .await;
  // The disabled key still claims its rule: a later rule another
  // key is bound to, which the token matches too, does not take it.
  let apps = create(
    "onbtok-apps-key",
    Some("onbtok-cluster"),
    Some("onbtok-apps"),
  )
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  refused_token(
    token("system:serviceaccount:apps:periphery", AUDIENCE, 600),
    ip(21),
    StatusCode::UNAUTHORIZED,
    "Invalid client credentials",
  )
  .await;
  // Another pod of the namespace is that later key's.
  let auth = onboarding_token::authenticate(
    &token("system:serviceaccount:apps:worker", AUDIENCE, 600),
    ip(22),
  )
  .await
  .unwrap();
  assert!(
    matches!(auth.client, Client::OnboardingKey(key) if key.id.0 == apps.created.id.0)
  );
  query::onboarding_key::delete_onboarding_key(
    apps.created.id.0.clone(),
  )
  .await
  .unwrap();
  UpdateOnboardingKey {
    enabled: Some(true),
    ..update(&bound.created.id)
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  // The window of the devices is validated on an update too.
  let e = UpdateOnboardingKey {
    device_delete_after_disconnect_secs: Some(599),
    ..update(&bound.created.id)
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(e.status, StatusCode::BAD_REQUEST, "{}", e.error);

  // ==== a key is what it was created as ====
  let e = UpdateOnboardingKey {
    public_key: Some(test_public_key("onbtok-pods-pk")),
    ..update(&bound.created.id)
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(e.status, StatusCode::BAD_REQUEST, "{}", e.error);
  let pair = create("onbtok-pair", None, None)
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap();
  assert!(pair.private_key.starts_with("O_"));
  let e = UpdateOnboardingKey {
    rule_id: Some(String::from("onbtok-ci")),
    ..update(&pair.created.id)
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(e.status, StatusCode::BAD_REQUEST, "{}", e.error);
  // A bound key moves to another rule (which has to exist).
  let e = UpdateOnboardingKey {
    rule_id: Some(String::from("onbtok-nope")),
    ..update(&bound.created.id)
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap_err();
  assert_eq!(e.status, StatusCode::BAD_REQUEST, "{}", e.error);
  let moved = UpdateOnboardingKey {
    rule_id: Some(String::from("onbtok-ci")),
    ..update(&bound.created.id)
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(moved.issuer_id, "onbtok-cluster");
  assert_eq!(moved.rule_id, "onbtok-ci");
  let auth = onboarding_token::authenticate(
    &token("system:serviceaccount:ci:runner", AUDIENCE, 600),
    ip(7),
  )
  .await
  .unwrap();
  assert!(
    matches!(auth.client, Client::OnboardingKey(key) if key.id.0 == bound.created.id.0)
  );
  refused_token(
    token("system:serviceaccount:apps:periphery", AUDIENCE, 600),
    ip(8),
    StatusCode::BAD_REQUEST,
    "matches none of the rules",
  )
  .await;

  // ==== with no key bound at all, nothing is asked of the issuers ====
  query::onboarding_key::delete_onboarding_key(
    bound.created.id.0.clone(),
  )
  .await
  .unwrap();
  refused_token(
    token("system:serviceaccount:ci:runner", AUDIENCE, 600),
    ip(9),
    StatusCode::UNAUTHORIZED,
    "Invalid client credentials",
  )
  .await;

  // Cleanup: the key pair, the device, the issuer.
  query::onboarding_key::delete_onboarding_key(
    pair.created.id.0.clone(),
  )
  .await
  .unwrap();
  query::device::delete_device(device.id.0).await.unwrap();
  ti::delete_issuer(String::from("onbtok-cluster"))
    .await
    .unwrap();
}

/// An Ed25519 key an issuer publishes as a JWK, signing EdDSA tokens.
struct TestSigner {
  kid: String,
  encoding_key: jsonwebtoken::EncodingKey,
  /// The raw public key, base64url.
  x: String,
}

impl TestSigner {
  fn generate(kid: &str) -> TestSigner {
    let pair = mogh_pki::EncodedKeyPair::generate(
      mogh_pki::PkiKind::Signature,
    )
    .unwrap();
    // The private key as pem (pkcs8), the public one as base64 spki
    // der, whose last 32 bytes are the raw Ed25519 key.
    let pem = pair.private.as_pem();
    let spki = data_encoding::BASE64
      .decode(pair.public.as_bytes())
      .unwrap();
    let raw = &spki[spki.len() - 32..];
    TestSigner {
      kid: String::from(kid),
      encoding_key: jsonwebtoken::EncodingKey::from_ed_pem(
        pem.as_bytes(),
      )
      .unwrap(),
      x: data_encoding::BASE64URL_NOPAD.encode(raw),
    }
  }

  /// The key set publishing the key, as json.
  fn jwks(&self) -> String {
    serde_json::json!({
      "keys": [{
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": self.kid,
        "use": "sig",
        "alg": "EdDSA",
        "x": self.x,
      }]
    })
    .to_string()
  }

  /// A token of `issuer` for `subject`, expiring in `expires_in`
  /// seconds (negative: expired), shaped like a Kubernetes service
  /// account token.
  fn token(
    &self,
    issuer: &str,
    subject: &str,
    audience: &str,
    expires_in: i64,
  ) -> String {
    let now = chrono::Utc::now().timestamp();
    let header = jsonwebtoken::Header {
      alg: jsonwebtoken::Algorithm::EdDSA,
      kid: Some(self.kid.clone()),
      ..Default::default()
    };
    let (_, namespace, name) = {
      let mut parts = subject.rsplitn(3, ':');
      let name = parts.next().unwrap_or_default();
      let namespace = parts.next().unwrap_or_default();
      (parts.next(), namespace, name)
    };
    jsonwebtoken::encode(
      &header,
      &serde_json::json!({
        "iss": issuer,
        "sub": subject,
        "aud": [audience],
        "exp": now + expires_in,
        "iat": now - 1,
        "nbf": now - 1,
        "kubernetes.io": {
          "namespace": namespace,
          "serviceaccount": { "name": name, "uid": "sa-uid" },
          "pod": { "name": format!("{name}-abc12"), "uid": "pod-uid" },
        },
      }),
      &self.encoding_key,
    )
    .unwrap()
  }
}
