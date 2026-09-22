use super::*;

/// Stored external login providers: the client secret lives in an
/// envelope under an encryption key (never in the config json),
/// joins the key usage / in-use guard / key-wide rotation like
/// every other provider credential, and a provider whose secret
/// cannot be decrypted is handed out disabled: off the login page,
/// but still manageable (deletable, and re-securable under a usable
/// key).
///
/// Then the user side: links are keyed by provider, a provider's
/// groups / admin groups map onto the user on every login without
/// touching what was granted inside Cicada, and an unlink or the
/// provider's deletion takes what the link mapped away again.
pub(super) async fn login_providers_suite() {
  use cicada_client::{
    api::write::{
      RotateLoginProviderEnvelopeKey, UpdateEncryptionKey,
      UpdateLoginProviderEncryptionKey,
    },
    entities::encryption_key::EncryptionKeyId,
  };
  use mogh_auth_client::config::{
    ExternalLoginProvider, ExternalLoginProviderConfig,
    NamedOauthConfig, OidcConfig, TokenExchangeConfig,
  };
  use mogh_auth_server::user::AuthUserImpl as _;
  use mogh_resolver::Resolve as _;

  use crate::{
    auth::login_provider as lp,
    db::query::{
      login_provider as lpq,
      user::{ExternalLoginLink, ExternalUserReport},
    },
  };

  fn set_default(id: &EncryptionKeyId) -> UpdateEncryptionKey {
    UpdateEncryptionKey {
      cipher: None,
      id: id.clone(),
      name: None,
      path: None,
      provider: None,
      default: Some(true),
    }
  }
  fn oidc(id: &str, secret: &str) -> ExternalLoginProvider {
    ExternalLoginProvider {
      id: String::from(id),
      name: format!("OIDC {id}"),
      slug: format!("oidc-{}", id.to_lowercase()),
      registration_disabled: false,
      token_exchange: TokenExchangeConfig {
        enabled: true,
        audiences: vec![String::from("cicada-cli")],
        max_token_age_secs: 300,
      },
      config: ExternalLoginProviderConfig::Oidc(OidcConfig {
        enabled: true,
        provider: String::from("https://idp.example.com"),
        client_id: String::from("client-id"),
        client_secret: String::from(secret),
        groups_claim: String::from("groups"),
        admin_groups: vec![String::from("idp-admins")],
        ..Default::default()
      }),
    }
  }
  async fn credential_key(
    id: &cicada_client::entities::login_provider::LoginProviderId,
  ) -> Option<String> {
    lpq::get_login_provider_credential(id)
      .await
      .unwrap()
      .map(|credential| credential.key)
  }

  // Provider secrets are created under the instance default key.
  let previous_default =
    query::encryption_key::default_encryption_key()
      .await
      .unwrap();
  let k1 = seeded_memory_key("login-prov-k1", 71).await;
  let k2 = seeded_memory_key("login-prov-k2", 72).await;
  query::encryption_key::update_encryption_key(set_default(&k1.id))
    .await
    .unwrap();

  // ==== storage ====

  let created =
    lp::create_provider(oidc("lpOidc0000000001", "s3cret"))
      .await
      .unwrap();
  assert_eq!(created.provider_id, "lpOidc0000000001");
  assert_eq!(created.name, "OIDC lpOidc0000000001");
  assert_eq!(created.slug, "oidc-lpoidc0000000001");
  assert_eq!(created.kind, ExternalLoginKind::Oidc);
  assert!(created.enabled);
  assert!(created.token_exchange.enabled);
  // The record carries the configuration with the secret blanked,
  // and the auth server's redirect uri for the slug.
  assert_eq!(
    created.config.as_ref().unwrap().client_secret(),
    "",
    "the record never carries the secret"
  );
  assert_eq!(
    created.redirect_uri,
    format!(
      "{}/auth/external/oidc-lpoidc0000000001/callback",
      crate::config::core_config().host
    )
  );
  assert!(created.secret_set);
  assert_eq!(
    created.encryption_key.as_ref().map(|key| key.0.as_str()),
    Some(k1.id.0.as_str())
  );

  // The secret is nowhere on the row in the clear.
  let (config, envelope): (serde_json::Value, String) =
    sqlx::query_as(
      "SELECT config, credential_data FROM login_providers \
      WHERE provider_id = $1",
    )
    .bind("lpOidc0000000001")
    .fetch_one(crate::db::pool())
    .await
    .unwrap();
  assert_eq!(config["params"]["client_secret"], "");
  assert_eq!(config["params"]["client_id"], "client-id");
  assert!(!config.to_string().contains("s3cret"));
  assert!(!envelope.contains("s3cret"));

  // The auth server gets it back decrypted, listed and by id.
  let listed = lp::list_providers().await.unwrap();
  let provider = listed
    .iter()
    .find(|provider| provider.id == "lpOidc0000000001")
    .unwrap();
  assert_eq!(provider.config.client_secret(), "s3cret");
  assert_eq!(*provider, oidc("lpOidc0000000001", "s3cret"));
  let provider = lp::get_provider(String::from("lpOidc0000000001"))
    .await
    .unwrap()
    .unwrap();
  assert_eq!(provider.config.client_secret(), "s3cret");
  assert!(
    lp::get_provider(String::from("unknown"))
      .await
      .unwrap()
      .is_none()
  );

  // Auth ids are never shared by two providers.
  let err = lp::create_provider(oidc("lpOidc0000000001", "other"))
    .await
    .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::CONFLICT);
  // Neither are slugs (the auth server checks them first; the
  // index catches a race, and rows edited behind the api).
  let mut same_slug = oidc("lpOidc0000000002", "other");
  same_slug.slug = String::from("oidc-lpoidc0000000001");
  let err = lp::create_provider(same_slug).await.unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::CONFLICT);
  assert_eq!(lpq::list_login_providers().await.unwrap().len(), 1);

  // A provider without a client secret holds no envelope, and
  // references no key.
  let github = lp::create_provider(ExternalLoginProvider {
    id: String::from("lpGithub00000001"),
    name: String::from("Github"),
    slug: String::from("company-github"),
    registration_disabled: true,
    token_exchange: Default::default(),
    config: ExternalLoginProviderConfig::Github(NamedOauthConfig {
      enabled: false,
      client_id: String::from("gh-client"),
      client_secret: String::new(),
    }),
  })
  .await
  .unwrap();
  assert_eq!(github.kind, ExternalLoginKind::Github);
  assert!(!github.enabled);
  assert!(!github.token_exchange.enabled);
  assert!(github.registration_disabled);
  assert!(!github.secret_set);
  assert!(github.encryption_key.is_none());
  assert_eq!(lpq::list_login_providers().await.unwrap().len(), 2);

  // ==== updates ====

  // Saving with the same secret (the auth server carries the
  // existing one over) leaves the envelope alone...
  let before = credential_key(&created.id).await;
  let mut renamed = oidc("lpOidc0000000001", "s3cret");
  renamed.name = String::from("Company SSO");
  renamed.registration_disabled = true;
  let updated = lp::update_provider(renamed).await.unwrap();
  assert_eq!(updated.id.0, created.id.0);
  assert_eq!(updated.name, "Company SSO");
  assert!(updated.registration_disabled);
  assert_eq!(credential_key(&created.id).await, before);
  // ...a new secret replaces it (and the cache is dropped)...
  lp::update_provider(oidc("lpOidc0000000001", "rotated"))
    .await
    .unwrap();
  assert_ne!(credential_key(&created.id).await, before);
  assert_eq!(
    lp::get_provider(String::from("lpOidc0000000001"))
      .await
      .unwrap()
      .unwrap()
      .config
      .client_secret(),
    "rotated"
  );
  // ...and removing the secret drops the envelope with its key.
  let cleared = lp::update_provider(oidc("lpOidc0000000001", ""))
    .await
    .unwrap();
  assert!(!cleared.secret_set);
  assert!(cleared.encryption_key.is_none());
  let updated =
    lp::update_provider(oidc("lpOidc0000000001", "s3cret"))
      .await
      .unwrap();
  assert_eq!(
    updated.encryption_key.as_ref().map(|key| key.0.as_str()),
    Some(k1.id.0.as_str())
  );
  let err =
    lp::update_provider(oidc("unknown", "x")).await.unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::NOT_FOUND);

  // ==== encryption key integration ====

  let used = lpq::list_login_providers_by_encryption_key(&k1.id)
    .await
    .unwrap();
  assert_eq!(used.len(), 1);
  assert_eq!(used[0].id.0, created.id.0);
  assert!(
    query::encryption_key::encryption_key_in_use(
      crate::db::pool(),
      &k1.id
    )
    .await
    .unwrap()
  );

  // Moving the secret is the super admin's, like the providers.
  let admin = user_client("login-prov-admin", true, Vec::new()).await;
  let err = UpdateLoginProviderEncryptionKey {
    id: created.id.clone(),
    encryption_key: k2.id.clone(),
  }
  .resolve(&write_args(admin))
  .await
  .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);
  let super_admin = query::user::create_user(CreateUser {
    username: String::from("login-prov-super"),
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
  let moved = UpdateLoginProviderEncryptionKey {
    id: created.id.clone(),
    encryption_key: k2.id.clone(),
  }
  .resolve(&write_args(super_admin.clone()))
  .await
  .unwrap();
  assert_eq!(
    moved.encryption_key.as_ref().map(|key| key.0.as_str()),
    Some(k2.id.0.as_str())
  );
  let before = credential_key(&created.id).await;
  RotateLoginProviderEnvelopeKey {
    id: created.id.clone(),
  }
  .resolve(&write_args(super_admin.clone()))
  .await
  .unwrap();
  assert_ne!(credential_key(&created.id).await, before);
  // A provider without a secret no-ops.
  let untouched = UpdateLoginProviderEncryptionKey {
    id: github.id.clone(),
    encryption_key: k2.id.clone(),
  }
  .resolve(&write_args(super_admin.clone()))
  .await
  .unwrap();
  assert!(untouched.encryption_key.is_none());

  // The key-wide rotation takes the secret along.
  let moved = crate::encryption::rotate_key_contents(
    &k2.id,
    &k1.id,
    Vec::new(),
  )
  .await
  .unwrap();
  assert_eq!(moved.login_providers, 1);
  assert!(
    lpq::list_login_providers_by_encryption_key(&k2.id)
      .await
      .unwrap()
      .is_empty()
  );
  lp::invalidate_cache();
  assert_eq!(
    lp::get_provider(String::from("lpOidc0000000001"))
      .await
      .unwrap()
      .unwrap()
      .config
      .client_secret(),
    "s3cret"
  );

  // A key awaiting initialization: its providers are handed out
  // disabled and without a secret (off the login page, refused at
  // the login urls), the others untouched.
  let under_k2 = UpdateLoginProviderEncryptionKey {
    id: created.id.clone(),
    encryption_key: k2.id.clone(),
  }
  .resolve(&write_args(super_admin))
  .await
  .unwrap();
  assert_eq!(
    under_k2.encryption_key.as_ref().map(|key| key.0.as_str()),
    Some(k2.id.0.as_str())
  );
  crate::encryption::encryption_keys().remove(&k2.id.0);
  lp::invalidate_cache();
  let listed = lp::list_providers().await.unwrap();
  assert_eq!(listed.len(), 2);
  for unusable in [
    listed
      .iter()
      .find(|provider| provider.id == "lpOidc0000000001")
      .unwrap()
      .clone(),
    lp::get_provider(String::from("lpOidc0000000001"))
      .await
      .unwrap()
      .unwrap(),
  ] {
    assert!(!unusable.enabled());
    assert_eq!(unusable.config.client_secret(), "");
    assert_eq!(unusable.name, "OIDC lpOidc0000000001");
  }
  // The stored row is untouched: still enabled, secret in place.
  let record = lpq::get_login_provider(&created.id.0).await.unwrap();
  assert!(record.enabled && record.secret_set);
  // Saving what was handed out (disabled, no secret) would disable
  // the provider for good: refused, nothing changes.
  let mut echo = oidc("lpOidc0000000001", "");
  let ExternalLoginProviderConfig::Oidc(config) = &mut echo.config
  else {
    unreachable!()
  };
  config.enabled = false;
  let err = lp::update_provider(echo).await.unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::CONFLICT);
  let record = lpq::get_login_provider(&created.id.0).await.unwrap();
  assert!(record.enabled && record.secret_set);
  // Entering the secret again is the way out of a lost key: it is
  // stored under a key that encrypts (here the default, k1).
  let resecured =
    lp::update_provider(oidc("lpOidc0000000001", "re-entered"))
      .await
      .unwrap();
  assert_eq!(
    resecured.encryption_key.as_ref().map(|key| key.0.as_str()),
    Some(k1.id.0.as_str())
  );
  let usable = lp::get_provider(String::from("lpOidc0000000001"))
    .await
    .unwrap()
    .unwrap();
  assert!(usable.enabled());
  assert_eq!(usable.config.client_secret(), "re-entered");
  // An unusable provider can be deleted too (end of the suite
  // deletes one under a usable key; the path is the same query).
  crate::encryption::encryption_keys().insert(
    k2.id.0.clone(),
    mogh_encryption::Key::from_bytes(&mut [72; 32]),
    Default::default(),
  );
  lp::invalidate_cache();

  // A load that started before a write never caches over it.
  let (stale, _) = tokio::join!(lp::list_providers(), async {
    lp::invalidate_cache()
  });
  assert_eq!(stale.unwrap().len(), 2);

  // ==== group / admin mapping ====

  async fn user(
    id: &str,
  ) -> cicada_client::entities::user::UserRecord {
    query::user::get_user(id).await.unwrap()
  }
  fn groups(groups: &[&str]) -> Vec<String> {
    groups.iter().map(|group| group.to_string()).collect()
  }
  fn sync(
    groups: Option<Vec<String>>,
    admin: Option<bool>,
  ) -> ExternalUserReport {
    ExternalUserReport { groups, admin }
  }
  let provider_id = String::from("lpOidc0000000001");

  // Sign up: the reported groups are the user's, and the link's.
  let carol = query::user::sign_up_user(
    |_| CreateUser {
      username: String::from("login-prov-carol"),
      password: None,
      avatar: None,
      enabled: true,
      groups: Some(groups(&["devs", "ops"])),
      admin: None,
      super_admin: None,
      cidr_whitelist: None,
    },
    Some(ExternalLoginLink {
      provider_id: provider_id.clone(),
      kind: ExternalLoginKind::Oidc,
      external_id: String::from("carol-sub"),
      report: sync(Some(groups(&["devs", "ops"])), Some(false)),
    }),
  )
  .await
  .unwrap();
  let entity =
    query::user::get_user_entity(carol.clone()).await.unwrap();
  assert_eq!(entity.external_logins[0].provider_id, provider_id);
  assert_eq!(entity.external_logins[0].groups, ["devs", "ops"]);
  assert!(!entity.external_logins[0].admin);

  // A group granted inside Cicada.
  query::user::update_user(UpdateUser {
    id: UserId(carol.clone()),
    username: None,
    enabled: None,
    groups: Some(groups(&["devs", "ops", "local"])),
    admin: None,
    super_admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();

  // The next login: 'devs' is gone at the provider, 'sec' is new
  // (reported twice), and 'local' is now reported too. The link
  // does not take ownership of 'local': the user held it already.
  query::user::sync_external_user(
    carol.clone(),
    provider_id.clone(),
    sync(Some(groups(&["ops", "sec", "sec", "local"])), Some(true)),
  )
  .await
  .unwrap();
  let synced = user(&carol).await;
  assert_eq!(synced.groups, ["ops", "local", "sec"]);
  assert!(synced.admin);
  assert!(!synced.super_admin);
  let updated_at = synced.updated_at;
  let link = &query::user::get_user_entity(carol.clone())
    .await
    .unwrap()
    .external_logins[0];
  assert_eq!(link.groups, ["ops", "sec"]);
  assert!(link.admin);

  // No information leaves everything as it is, and an unchanged
  // report writes nothing (updated_at is user visible).
  for report in [
    sync(None, None),
    sync(Some(groups(&["ops", "sec", "local"])), Some(true)),
  ] {
    query::user::sync_external_user(
      carol.clone(),
      provider_id.clone(),
      report,
    )
    .await
    .unwrap();
  }
  let synced = user(&carol).await;
  assert_eq!(synced.groups, ["ops", "local", "sec"]);
  assert!(synced.admin);
  assert_eq!(synced.updated_at, updated_at);

  // Out of the admin groups: demoted. An empty report takes every
  // group the link put there, and only those: 'local' stays though
  // the provider reported (and now dropped) it.
  query::user::sync_external_user(
    carol.clone(),
    provider_id.clone(),
    sync(Some(Vec::new()), Some(false)),
  )
  .await
  .unwrap();
  let synced = user(&carol).await;
  assert_eq!(synced.groups, ["local"]);
  assert!(!synced.admin);

  // A super admin is never demoted by a provider.
  query::user::update_user(UpdateUser {
    id: UserId(carol.clone()),
    username: None,
    enabled: None,
    groups: None,
    admin: Some(true),
    super_admin: Some(true),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  query::user::sync_external_user(
    carol.clone(),
    provider_id.clone(),
    sync(None, Some(false)),
  )
  .await
  .unwrap();
  let synced = user(&carol).await;
  assert!(synced.admin && synced.super_admin);
  // Managing login providers is for acting super admins only.
  assert!(crate::auth::AuthUser(synced).is_admin());
  for (enabled, admin, super_admin) in [
    (false, true, true),
    (true, false, true),
    (true, true, false),
  ] {
    let mut user = user(&carol).await;
    user.enabled = enabled;
    user.admin = admin;
    user.super_admin = super_admin;
    assert!(!crate::auth::AuthUser(user).is_admin());
  }

  // A second link mapping an overlapping group: the group stays
  // while either link maps it.
  query::user::link_external_login(
    UserId(carol.clone()),
    ExternalLoginLink {
      provider_id: String::from("oidc"),
      kind: ExternalLoginKind::Oidc,
      external_id: String::from("carol-sub"),
      report: Default::default(),
    },
  )
  .await
  .unwrap();
  query::user::sync_external_user(
    carol.clone(),
    String::from("oidc"),
    sync(Some(groups(&["shared", "static-only"])), None),
  )
  .await
  .unwrap();
  query::user::sync_external_user(
    carol.clone(),
    provider_id.clone(),
    sync(Some(groups(&["shared", "stored-only"])), None),
  )
  .await
  .unwrap();
  assert_eq!(
    user(&carol).await.groups,
    ["local", "shared", "static-only", "stored-only"]
  );
  // One user per (provider, external id), one link per provider.
  let err = query::user::link_external_login(
    UserId(carol.clone()),
    ExternalLoginLink {
      provider_id: String::from("oidc"),
      kind: ExternalLoginKind::Oidc,
      external_id: String::from("carol-other-sub"),
      report: Default::default(),
    },
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::CONFLICT);

  // Unlinking takes the link's groups, unless another link maps
  // them too.
  query::user::unlink_external_login(
    carol.clone(),
    String::from("oidc"),
  )
  .await
  .unwrap();
  assert_eq!(
    user(&carol).await.groups,
    ["local", "shared", "stored-only"]
  );
  let err = query::user::unlink_external_login(
    carol.clone(),
    String::from("oidc"),
  )
  .await
  .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::NOT_FOUND);

  // The admin flag rests on the link that reported it: gone with
  // the link, unless another link says the same. (carol is a super
  // admin, never demoted: dave shows it.)
  let dave = query::user::sign_up_user(
    |_| CreateUser {
      username: String::from("login-prov-dave"),
      password: None,
      avatar: None,
      enabled: true,
      groups: None,
      admin: Some(true),
      super_admin: None,
      cidr_whitelist: None,
    },
    Some(ExternalLoginLink {
      provider_id: provider_id.clone(),
      kind: ExternalLoginKind::Oidc,
      external_id: String::from("dave-sub"),
      report: sync(None, Some(true)),
    }),
  )
  .await
  .unwrap();
  query::user::link_external_login(
    UserId(dave.clone()),
    ExternalLoginLink {
      provider_id: String::from("oidc"),
      kind: ExternalLoginKind::Oidc,
      external_id: String::from("dave-sub"),
      report: Default::default(),
    },
  )
  .await
  .unwrap();
  query::user::sync_external_user(
    dave.clone(),
    String::from("oidc"),
    sync(None, Some(true)),
  )
  .await
  .unwrap();
  query::user::unlink_external_login(
    dave.clone(),
    String::from("oidc"),
  )
  .await
  .unwrap();
  assert!(user(&dave).await.admin, "the stored link still says so");

  // ==== delete ====

  // Deleting the provider deletes its links, and what they mapped.
  let deleted =
    lp::delete_provider(provider_id.clone()).await.unwrap();
  assert_eq!(deleted.id.0, created.id.0);
  assert_eq!(user(&carol).await.groups, ["local"]);
  // What the provider granted goes with it: dave's admin flag
  // (carol's stays, she is a super admin).
  assert!(!user(&dave).await.admin);
  assert!(user(&carol).await.admin);
  assert!(
    query::user::get_user_entity(carol.clone())
      .await
      .unwrap()
      .external_logins
      .is_empty()
  );
  assert!(
    query::user::find_user_with_external_login(
      provider_id.clone(),
      String::from("carol-sub"),
    )
    .await
    .unwrap()
    .is_none()
  );
  assert!(
    lp::get_provider(provider_id.clone())
      .await
      .unwrap()
      .is_none()
  );
  let err = lp::delete_provider(provider_id).await.unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::NOT_FOUND);
  // The key is free again.
  assert!(
    !query::encryption_key::encryption_key_in_use(
      crate::db::pool(),
      &k1.id
    )
    .await
    .unwrap()
  );

  // Leave the instance as found for the suites after this one.
  lp::delete_provider(String::from("lpGithub00000001"))
    .await
    .unwrap();
  query::user::update_user(UpdateUser {
    id: UserId(carol.clone()),
    username: None,
    enabled: None,
    groups: None,
    admin: Some(false),
    super_admin: Some(false),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  query::encryption_key::update_encryption_key(set_default(
    &previous_default.id,
  ))
  .await
  .unwrap();
}
