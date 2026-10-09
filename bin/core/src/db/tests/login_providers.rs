use super::*;

/// Stored external login providers: the client secret, an app
/// secret, lives in an envelope under the app key (never in the
/// config json) and follows the app flag, joins the key usage /
/// in-use guard / key-wide rotation like every other provider
/// credential, and a provider whose secret cannot be decrypted is
/// handed out disabled: off the login page, but still manageable
/// (deletable, and re-securable under the app key).
///
/// Then the user side: links are keyed by provider, a provider's
/// groups / admin groups map onto the user on every login without
/// touching what was granted inside Cicada, and an unlink or the
/// provider's deletion takes what the link mapped away again.
pub(super) async fn login_providers_suite() {
  use cicada_client::api::{
    read::GetEncryptionKey,
    write::{
      RotateEncryptionKey, RotateLoginProviderEnvelopeKey,
      UninitializeEncryptionKey,
    },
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

  // Provider secrets are created under the app key (k1, also the
  // default).
  let previous_default =
    query::encryption_key::default_encryption_key()
      .await
      .unwrap();
  let k1 = seeded_memory_key("login-prov-k1", 71).await;
  let k2 = seeded_memory_key("login-prov-k2", 72).await;
  query::encryption_key::update_encryption_key(set_default_key(
    &k1.id, true,
  ))
  .await
  .unwrap();
  query::encryption_key::update_encryption_key(set_app_key(
    &k1.id, true,
  ))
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

  // Urls carrying credentials (URL userinfo) are refused (400) by
  // the hooks too, whatever the auth server let through: the OIDC
  // provider and redirect host, on create and update. Nothing is
  // stored, the refusal never echoes the credential.
  let with_credentials = |id: &str, field: &str| {
    let mut provider = oidc(id, "s3cret");
    let ExternalLoginProviderConfig::Oidc(config) =
      &mut provider.config
    else {
      unreachable!()
    };
    let url = String::from("https://sso:hunter2@idp.example.com");
    match field {
      "provider" => config.provider = url,
      _ => config.redirect_host = url,
    }
    provider
  };
  for field in ["provider", "redirect_host"] {
    use mogh_auth_server::AuthImpl as _;
    for result in [
      lp::create_provider(with_credentials(
        "lpOidcCreds00001",
        field,
      ))
      .await
      .map(|_| ()),
      crate::auth::CicadaAuthImpl
        .create_external_provider(with_credentials(
          "lpOidcCreds00001",
          field,
        ))
        .await,
      lp::update_provider(with_credentials(
        "lpOidc0000000001",
        field,
      ))
      .await
      .map(|_| ()),
      crate::auth::CicadaAuthImpl
        .update_external_provider(with_credentials(
          "lpOidc0000000001",
          field,
        ))
        .await,
    ] {
      let err = result.unwrap_err();
      assert_eq!(err.status, mogh_error::StatusCode::BAD_REQUEST);
      let message = format!("{:#}", err.error);
      assert!(message.contains(&format!("'{field}'")), "{message}");
      assert!(!message.contains("hunter2"), "{message}");
    }
  }
  assert!(
    lpq::find_stored_login_provider("lpOidcCreds00001")
      .await
      .unwrap()
      .is_none()
  );
  assert_eq!(
    lp::get_provider(String::from("lpOidc0000000001"))
      .await
      .unwrap()
      .unwrap()
      .config,
    oidc("lpOidc0000000001", "s3cret").config
  );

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

  let admin = user_client("login-prov-admin", true, Vec::new()).await;
  let super_admin = super_admin_client("login-prov-super").await;
  let key_of =
    |id: cicada_client::entities::login_provider::LoginProviderId| async move {
      lpq::get_login_provider(&id.0)
        .await
        .unwrap()
        .encryption_key
        .map(|key| key.0)
    };
  let unrotated =
    |id: cicada_client::entities::encryption_key::EncryptionKeyId| {
      let super_admin = super_admin.clone();
      async move {
        GetEncryptionKey { id }
          .resolve(&read_args(super_admin))
          .await
          .unwrap()
          .unrotated_app_secrets
      }
    };
  let set_app = |key: &cicada_client::entities::encryption_key::EncryptionKeyId,
                 client: &crate::auth::middleware::Client| {
    let request = set_app_key(key, true);
    let args = write_args(client.clone());
    async move { request.resolve(&args).await }
  };

  // A TOTP secret, the other app secret, moves along with the
  // provider's.
  let totp_user = user_client("login-prov-totp", false, Vec::new())
    .await
    .into_user()
    .unwrap();
  {
    use mogh_auth_server::AuthImpl as _;
    crate::auth::CicadaAuthImpl
      .update_user_stored_totp(
        totp_user.id.0.clone(),
        String::from("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
        Vec::new(),
      )
      .await
      .unwrap();
  }
  let totp_key = || async {
    query::user::get_user(&totp_user.id.0)
      .await
      .unwrap()
      .totp_encryption_key
      .map(|key| key.0)
  };
  assert_eq!(totp_key().await, Some(k1.id.0.clone()));

  // Both rest under k1; a key-wide rotation (straight on the
  // contents, so the flag stays) puts them under k2, and the app
  // key reports them as unrotated.
  let moved = crate::encryption::rotate_key_contents(
    &k1.id,
    &k2.id,
    Vec::new(),
    true,
  )
  .await
  .unwrap();
  assert_eq!((moved.login_providers, moved.users), (1, 1));
  assert_eq!(unrotated(k1.id.clone()).await, 2);
  assert_eq!(unrotated(k2.id.clone()).await, 0, "not the app key");
  // An unchanged secret stays where it rests (no churn)...
  let kept = lp::update_provider(oidc("lpOidc0000000001", "s3cret"))
    .await
    .unwrap();
  assert_eq!(
    kept.encryption_key.as_ref().map(|key| key.0.as_str()),
    Some(k2.id.0.as_str())
  );
  // ...a changed one is sealed under the app key.
  lp::update_provider(oidc("lpOidc0000000001", "changed"))
    .await
    .unwrap();
  assert_eq!(key_of(created.id.clone()).await, Some(k1.id.0.clone()));
  assert_eq!(unrotated(k1.id.clone()).await, 1);

  // Choosing the app key is the super admin's, even as a re-run
  // on the holder, and moves every app secret onto it.
  let err = set_app(&k2.id, &admin).await.unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);
  let err = set_app(&k1.id, &admin).await.unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);
  let chosen = set_app(&k2.id, &super_admin).await.unwrap();
  assert!(chosen.app);
  assert_eq!(chosen.unrotated_app_secrets, 0);
  assert_eq!(key_of(created.id.clone()).await, Some(k2.id.0.clone()));
  assert_eq!(totp_key().await, Some(k2.id.0.clone()));
  assert!(
    !query::encryption_key::get_encryption_key(&k1.id.0)
      .await
      .unwrap()
      .app
  );
  // The cache was dropped with the move: the provider still works.
  assert_eq!(
    lp::get_provider(String::from("lpOidc0000000001"))
      .await
      .unwrap()
      .unwrap()
      .config
      .client_secret(),
    "changed"
  );

  // A source key that can't load: the move errors with the
  // remainder, keeps the flag, and the app key reports what is
  // left; setting it again once the cause is fixed finishes it.
  set_app(&k1.id, &super_admin).await.unwrap();
  assert_eq!(totp_key().await, Some(k1.id.0.clone()));
  crate::encryption::encryption_keys().remove(&k1.id.0);
  let err = set_app(&k2.id, &super_admin).await.unwrap_err();
  assert!(
    format!("{:#}", err.error).contains("Moved 0 of 2 app secrets"),
    "{:#}",
    err.error
  );
  assert!(
    query::encryption_key::get_encryption_key(&k2.id.0)
      .await
      .unwrap()
      .app
  );
  assert_eq!(unrotated(k2.id.clone()).await, 2);
  crate::encryption::encryption_keys().insert(
    k1.id.0.clone(),
    mogh_encryption::Key::from_bytes(&mut [71; 32]),
    Default::default(),
  );
  let finished = set_app(&k2.id, &super_admin).await.unwrap();
  assert_eq!(finished.unrotated_app_secrets, 0);
  assert_eq!(key_of(created.id.clone()).await, Some(k2.id.0.clone()));
  assert_eq!(totp_key().await, Some(k2.id.0.clone()));

  // Setting the flag on a key awaiting initialization is refused
  // before it is committed (409), nothing moves.
  let unloaded = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      kind: cicada_client::entities::encryption_key::EncryptionKeyKind::Memory,
      path: None,
      ..disk_key_query("login-prov-unloaded")
    },
  )
  .await
  .unwrap();
  let err = set_app(&unloaded.id, &super_admin).await.unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::CONFLICT);
  assert!(
    format!("{:#}", err.error).contains("initialize it first"),
    "{:#}",
    err.error
  );
  assert!(
    !query::encryption_key::get_encryption_key(&unloaded.id.0)
      .await
      .unwrap()
      .app
  );

  // The envelope rotation stays (a fresh DEK, same key).
  let before = credential_key(&created.id).await;
  RotateLoginProviderEnvelopeKey {
    id: created.id.clone(),
  }
  .resolve(&write_args(super_admin.clone()))
  .await
  .unwrap();
  assert_ne!(credential_key(&created.id).await, before);
  assert_eq!(key_of(created.id.clone()).await, Some(k2.id.0.clone()));

  // The key-wide rotation off the app key is the super admin's; it
  // carries the app flag to the target along with the secrets, and
  // only that one: a source holding both flags keeps the default.
  query::encryption_key::update_encryption_key(set_default_key(
    &k2.id, true,
  ))
  .await
  .unwrap();
  let rotate = RotateEncryptionKey {
    from: k2.id.clone(),
    to: k1.id.clone(),
  };
  let err = rotate
    .clone()
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);
  let moved = rotate
    .resolve(&write_args(super_admin.clone()))
    .await
    .unwrap();
  assert_eq!((moved.login_providers, moved.users), (1, 1));
  let k1_now = query::encryption_key::get_encryption_key(&k1.id.0)
    .await
    .unwrap();
  assert!(k1_now.app && !k1_now.default, "to: app, not default");
  let k2_now = query::encryption_key::get_encryption_key(&k2.id.0)
    .await
    .unwrap();
  assert!(k2_now.default && !k2_now.app, "from: default, not app");
  // The default back on k1, as the rest of the suite expects.
  query::encryption_key::update_encryption_key(set_default_key(
    &k1.id, true,
  ))
  .await
  .unwrap();
  assert!(
    lpq::list_login_providers_by_encryption_key(&k2.id)
      .await
      .unwrap()
      .is_empty()
  );
  assert_eq!(
    lp::get_provider(String::from("lpOidc0000000001"))
      .await
      .unwrap()
      .unwrap()
      .config
      .client_secret(),
    "changed"
  );

  // Uninitializing the key a provider's secret rests under drops
  // the provider cache: the provider is unusable at once. k1 is
  // the app key, so it takes a super admin.
  UninitializeEncryptionKey { id: k1.id.clone() }
    .resolve(&write_args(super_admin.clone()))
    .await
    .unwrap();
  assert!(
    !lp::get_provider(String::from("lpOidc0000000001"))
      .await
      .unwrap()
      .unwrap()
      .enabled()
  );
  // While the app key awaits initialization, new client secrets
  // are refused (409) rather than sealed under another key.
  let err = lp::create_provider(oidc("lpOidc0000000009", "fresh"))
    .await
    .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::CONFLICT);
  assert!(
    format!("{:#}", err.error)
      .contains("The app key 'login-prov-k1' awaits initialization"),
    "{:#}",
    err.error
  );
  assert!(
    lp::get_provider(String::from("lpOidc0000000009"))
      .await
      .unwrap()
      .is_none()
  );
  crate::encryption::encryption_keys().insert(
    k1.id.0.clone(),
    mogh_encryption::Key::from_bytes(&mut [71; 32]),
    Default::default(),
  );
  lp::invalidate_cache();

  // A key awaiting initialization: its providers are handed out
  // disabled and without a secret (off the login page, refused at
  // the login urls), the others untouched.
  crate::encryption::rotate_key_contents(
    &k1.id,
    &k2.id,
    Vec::new(),
    true,
  )
  .await
  .unwrap();
  assert_eq!(key_of(created.id.clone()).await, Some(k2.id.0.clone()));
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
  // sealed under the app key (k1).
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
  // The TOTP secret left on k2 moves home with the flag.
  set_app(&k1.id, &super_admin).await.unwrap();
  assert_eq!(totp_key().await, Some(k1.id.0.clone()));
  query::user::update_user_totp(&totp_user.id.0, None, Vec::new())
    .await
    .unwrap();
  purge_key(&unloaded.id).await;

  // A load that started before a write never caches over it.
  let (stale, _) = tokio::join!(lp::list_providers(), async {
    lp::invalidate_cache()
  });
  assert_eq!(stale.unwrap().len(), 2);

  // ==== group / admin mapping ====

  async fn user(id: &str) -> crate::db::records::UserRecord {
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
      stored_provider: false,
    }),
    false,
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
    true,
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
      true,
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
    true,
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
    true,
    sync(None, Some(false)),
  )
  .await
  .unwrap();
  let synced = user(&carol).await;
  assert!(synced.admin && synced.super_admin);
  // Managing login providers is for acting super admins only.
  assert!(crate::auth::AuthUser::from(synced).is_admin());
  for (enabled, admin, super_admin) in [
    (false, true, true),
    (true, false, true),
    (true, true, false),
  ] {
    let mut user = user(&carol).await;
    user.enabled = enabled;
    user.admin = admin;
    user.super_admin = super_admin;
    assert!(!crate::auth::AuthUser::from(user).is_admin());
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
      stored_provider: false,
    },
  )
  .await
  .unwrap();
  query::user::sync_external_user(
    carol.clone(),
    String::from("oidc"),
    false,
    sync(Some(groups(&["shared", "static-only"])), None),
  )
  .await
  .unwrap();
  query::user::sync_external_user(
    carol.clone(),
    provider_id.clone(),
    true,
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
      stored_provider: false,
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
      stored_provider: false,
    }),
    false,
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
      stored_provider: false,
    },
  )
  .await
  .unwrap();
  query::user::sync_external_user(
    dave.clone(),
    String::from("oidc"),
    false,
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

  // ==== a stored configuration that no longer parses ====

  // A row the auth server no longer understands (an upgrade
  // changed the configuration's shape) is left out of the listing,
  // logged, as the login page leaves it out, instead of failing the
  // listing of every provider; it still deletes by its id, the
  // delete mapping no configuration.
  let broken =
    lp::create_provider(oidc("lpBroken00000001", "s3cret"))
      .await
      .unwrap();
  let broken_uuid = crate::db::sql::id_uuid(&broken.id).unwrap();
  // The kind stays one the schema allows; a field changed type.
  sqlx::query(
    "UPDATE login_providers \
    SET config = jsonb_set(config, '{params,enabled}', '\"yes\"') \
    WHERE id = $1",
  )
  .bind(broken_uuid)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let listed = lpq::list_login_providers().await.unwrap();
  assert!(
    listed.iter().all(|provider| provider.id.0 != broken.id.0),
    "the unparseable provider is left out"
  );
  assert!(
    listed
      .iter()
      .any(|provider| provider.provider_id == "lpGithub00000001"),
    "the other providers are listed"
  );
  let deleted = lp::delete_provider(String::from("lpBroken00000001"))
    .await
    .unwrap();
  assert_eq!(deleted.id.0, broken.id.0);
  assert_eq!(deleted.name, "OIDC lpBroken00000001");
  let gone: bool = sqlx::query_scalar(
    "SELECT NOT EXISTS (SELECT 1 FROM login_providers WHERE id = $1)",
  )
  .bind(broken_uuid)
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert!(gone, "the delete committed");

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
  query::encryption_key::update_encryption_key(set_default_key(
    &previous_default.id,
    true,
  ))
  .await
  .unwrap();
  query::encryption_key::update_encryption_key(set_app_key(
    &k1.id, false,
  ))
  .await
  .unwrap();
}

/// What a move of the app secrets leaves behind, and how it is
/// finished:
/// - CreateEncryptionKey `app: true` while an app secret rests on
///   a key that cannot load: the create still answers with the
///   record (and its key material, a Memory key's only copy), the
///   new key holds the flag, the remainder shows as its
///   `unrotated_app_secrets`, and UpdateEncryptionKey `app: true`
///   finishes the move once the source loads.
/// - RotateEncryptionKey off the app key with an app secret that
///   cannot move (a corrupt client secret envelope): the flag is on
///   the target, the remainder counted there, and a super admin's
///   re-run finishes it.
///
/// Runs on an instance holding no other app secret (the suite
/// before this one clears its own), so the counts are exact.
pub(super) async fn app_key_remainder_suite() {
  use cicada_client::{
    api::{
      read::GetEncryptionKey,
      write::{CreateEncryptionKey, RotateEncryptionKey},
    },
    entities::encryption_key::{EncryptionKeyId, EncryptionKeyKind},
  };
  use mogh_auth_client::config::{
    ExternalLoginProvider, ExternalLoginProviderConfig,
    NamedOauthConfig,
  };
  use mogh_resolver::Resolve as _;

  use crate::{
    auth::login_provider as lp, db::query::login_provider as lpq,
  };

  let admin = user_client("app-rem-admin", true, Vec::new()).await;
  let super_admin = super_admin_client("app-rem-super").await;
  let unrotated = |id: EncryptionKeyId| {
    let super_admin = super_admin.clone();
    async move {
      GetEncryptionKey { id }
        .resolve(&read_args(super_admin))
        .await
        .unwrap()
        .unrotated_app_secrets
    }
  };
  let is_app = |id: EncryptionKeyId| async move {
    query::encryption_key::get_encryption_key(&id.0)
      .await
      .unwrap()
      .app
  };

  // ==== create as the app key, a source that cannot load ====

  let source = seeded_memory_key("app-rem-source", 121).await;
  query::encryption_key::update_encryption_key(set_app_key(
    &source.id, true,
  ))
  .await
  .unwrap();
  let totp_user = user_client("app-rem-totp", false, Vec::new())
    .await
    .into_user()
    .unwrap();
  {
    use mogh_auth_server::AuthImpl as _;
    crate::auth::CicadaAuthImpl
      .update_user_stored_totp(
        totp_user.id.0.clone(),
        String::from("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"),
        Vec::new(),
      )
      .await
      .unwrap();
  }
  let totp_key = || async {
    query::user::get_user(&totp_user.id.0)
      .await
      .unwrap()
      .totp_encryption_key
      .map(|key| key.0)
  };
  assert_eq!(totp_key().await, Some(source.id.0.clone()));
  crate::encryption::encryption_keys().remove(&source.id.0);

  let created = CreateEncryptionKey {
    kms: false,
    name: String::from("app-rem-created"),
    kind: EncryptionKeyKind::Memory,
    key: None,
    path: None,
    provider: None,
    key_id: None,
    default: false,
    app: true,
    cipher: None,
  }
  .resolve(&write_args(super_admin.clone()))
  .await
  .expect("a failed move only warns: the create answers");
  assert!(
    created.key.as_deref().is_some_and(|key| !key.is_empty()),
    "the response carries the key material"
  );
  assert!(created.app);
  assert!(is_app(created.id.clone()).await);
  assert!(!is_app(source.id.clone()).await);
  assert!(unrotated(created.id.clone()).await > 0);
  assert_eq!(unrotated(created.id.clone()).await, 1);
  assert_eq!(totp_key().await, Some(source.id.0.clone()));

  // The source loads again: setting the flag again finishes it.
  crate::encryption::encryption_keys().insert(
    source.id.0.clone(),
    mogh_encryption::Key::from_bytes(&mut [121; 32]),
    Default::default(),
  );
  let finished = set_app_key(&created.id, true)
    .resolve(&write_args(super_admin.clone()))
    .await
    .unwrap();
  assert!(finished.app);
  assert_eq!(finished.unrotated_app_secrets, 0);
  assert_eq!(unrotated(created.id.clone()).await, 0);
  assert_eq!(totp_key().await, Some(created.id.0.clone()));

  // ==== rotate off the app key, a secret that cannot move ====

  let to = seeded_memory_key("app-rem-to", 122).await;
  let provider = lp::create_provider(ExternalLoginProvider {
    id: String::from("appRemProvider01"),
    name: String::from("App remainder provider"),
    slug: String::from("app-rem-provider"),
    registration_disabled: false,
    token_exchange: Default::default(),
    config: ExternalLoginProviderConfig::Github(NamedOauthConfig {
      enabled: true,
      client_id: String::from("client-id"),
      client_secret: String::from("remainder-secret"),
    }),
  })
  .await
  .unwrap();
  assert_eq!(
    provider.encryption_key.as_ref().map(|key| key.0.as_str()),
    Some(created.id.0.as_str())
  );
  // Corrupt the wrapped DEK: the envelope can't be unwrapped (so
  // not rewrapped) until it is put back.
  let wrapped = lpq::get_login_provider_credential(&provider.id)
    .await
    .unwrap()
    .unwrap()
    .key;
  let set_wrapped = |wrapped: String| {
    let id = provider.id.clone();
    async move {
      sqlx::query(
        "UPDATE login_providers SET credential_key = $2 WHERE id = $1",
      )
      .bind(crate::db::sql::id_uuid(&id).unwrap())
      .bind(wrapped)
      .execute(crate::db::pool())
      .await
      .unwrap();
    }
  };
  set_wrapped(String::from("corrupt")).await;

  let rotate = RotateEncryptionKey {
    from: created.id.clone(),
    to: to.id.clone(),
  };
  let err = rotate
    .clone()
    .resolve(&write_args(super_admin.clone()))
    .await
    .unwrap_err();
  assert!(
    format!("{:#}", err.error).contains("1 row(s) failed to rotate"),
    "{:#}",
    err.error
  );
  // The flag moved first and stays; the TOTP secret followed it,
  // the provider's is the remainder, counted on the new app key.
  assert!(is_app(to.id.clone()).await);
  assert!(!is_app(created.id.clone()).await);
  assert_eq!(totp_key().await, Some(to.id.0.clone()));
  assert_eq!(
    lpq::get_login_provider(&provider.id.0)
      .await
      .unwrap()
      .encryption_key
      .map(|key| key.0),
    Some(created.id.0.clone())
  );
  assert_eq!(unrotated(to.id.clone()).await, 1);
  assert_eq!(
    unrotated(created.id.clone()).await,
    0,
    "not the app key"
  );

  // The cause fixed, the re-run is still a super admin's (the
  // source holds a client secret) and finishes the move.
  set_wrapped(wrapped).await;
  let err = rotate
    .clone()
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap_err();
  assert_eq!(err.status, mogh_error::StatusCode::FORBIDDEN);
  let moved = rotate
    .resolve(&write_args(super_admin.clone()))
    .await
    .unwrap();
  assert_eq!((moved.login_providers, moved.users), (1, 0));
  assert_eq!(unrotated(to.id.clone()).await, 0);
  assert!(is_app(to.id.clone()).await);
  lp::invalidate_cache();
  assert_eq!(
    lp::get_provider(String::from("appRemProvider01"))
      .await
      .unwrap()
      .unwrap()
      .config
      .client_secret(),
    "remainder-secret"
  );

  // ==== a listing gone stale ====

  // The move lists the providers once, then re-reads each one's
  // envelope: one rewritten under another key in between is never
  // unwrapped with the listed key (a failure although nothing was
  // left behind).
  let key_of = || async {
    lpq::get_login_provider(&provider.id.0)
      .await
      .unwrap()
      .encryption_key
      .map(|key| key.0)
  };
  crate::encryption::rotate_key_contents(
    &to.id,
    &created.id,
    Vec::new(),
    true,
  )
  .await
  .unwrap();
  let listing =
    || lpq::list_login_providers_with_secret_off_key(&to.id);
  // Saved since the listing: sealed under the app key already,
  // nothing to move.
  let stale = listing().await.unwrap();
  assert_eq!(stale.len(), 1);
  lp::update_provider(ExternalLoginProvider {
    id: String::from("appRemProvider01"),
    name: String::from("App remainder provider"),
    slug: String::from("app-rem-provider"),
    registration_disabled: false,
    token_exchange: Default::default(),
    config: ExternalLoginProviderConfig::Github(NamedOauthConfig {
      enabled: true,
      client_id: String::from("client-id"),
      client_secret: String::from("resaved-secret"),
    }),
  })
  .await
  .unwrap();
  assert_eq!(key_of().await, Some(to.id.0.clone()));
  assert_eq!(
    crate::encryption::move_listed_app_secrets(
      Vec::new(),
      stale,
      &to.id
    )
    .await
    .unwrap(),
    0
  );
  assert_eq!(key_of().await, Some(to.id.0.clone()));
  // Moved to a third key since the listing: skipped, not failed;
  // the next move takes it from there.
  crate::encryption::rotate_key_contents(
    &to.id,
    &created.id,
    Vec::new(),
    true,
  )
  .await
  .unwrap();
  let stale = listing().await.unwrap();
  crate::encryption::rotate_key_contents(
    &created.id,
    &source.id,
    Vec::new(),
    true,
  )
  .await
  .unwrap();
  assert_eq!(
    crate::encryption::move_listed_app_secrets(
      Vec::new(),
      stale,
      &to.id
    )
    .await
    .unwrap(),
    0
  );
  assert_eq!(key_of().await, Some(source.id.0.clone()));
  // With the TOTP secret, which the key-wide moves took along.
  assert_eq!(unrotated(to.id.clone()).await, 2);
  assert_eq!(
    crate::encryption::rotate_app_secrets_onto_key(&to.id)
      .await
      .unwrap(),
    2
  );
  assert_eq!(key_of().await, Some(to.id.0.clone()));
  assert_eq!(totp_key().await, Some(to.id.0.clone()));
  lp::invalidate_cache();
  assert_eq!(
    lp::get_provider(String::from("appRemProvider01"))
      .await
      .unwrap()
      .unwrap()
      .config
      .client_secret(),
    "resaved-secret"
  );

  // Leave no app secret, flag or key behind.
  lp::delete_provider(String::from("appRemProvider01"))
    .await
    .unwrap();
  query::user::update_user_totp(&totp_user.id.0, None, Vec::new())
    .await
    .unwrap();
  query::encryption_key::update_encryption_key(set_app_key(
    &to.id, false,
  ))
  .await
  .unwrap();
  for key in [&source, &created, &to] {
    purge_key(&key.id).await;
  }
}
