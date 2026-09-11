use super::*;

/// Key providers at the query layer: inline KMS credentials are
/// stored atomically with the row, read back as the envelope,
/// moved between bootstrap keys, cleared on the switch back to
/// files, and counted by the bootstrap key's usage; keys pin
/// their provider (archived included) and the database restricts
/// purging a referenced provider or bootstrap key.
pub(super) async fn key_providers_suite() {
  use cicada_client::{
    api::write::UpdateKeyProvider,
    entities::{
      EncryptedData,
      encryption_key::EncryptionKeyKind,
      key_provider::{KeyProviderId, KeyProviderKind},
    },
  };

  use crate::db::query::{encryption_key as ek, key_provider as kp};
  use crate::db::sql::{id_uuid, new_id};

  fn disk_key_query(name: &str) -> ek::CreateEncryptionKeyQuery {
    ek::CreateEncryptionKeyQuery {
      name: name.to_string(),
      kind: EncryptionKeyKind::Disk,
      key: None,
      path: Some(format!("/var/lib/cicada/{name}.key")),
      provider: None,
      key_id: None,
      verification: String::from("verification"),
      verification_encrypted: String::from("verification-encrypted"),
      verification_nonce: String::from("verification-nonce"),
      cipher: Default::default(),
      default: false,
    }
  }

  fn provider_query(
    name: &str,
    encryption_key: Option<uuid::Uuid>,
    credential: Option<EncryptedData>,
  ) -> kp::CreateKeyProviderQuery {
    kp::CreateKeyProviderQuery {
      id: new_id(),
      name: name.to_string(),
      kind: KeyProviderKind::Vault,
      endpoint: String::from("http://127.0.0.1:8200"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: credential
        .is_none()
        .then(|| String::from("/var/lib/cicada/vault-token")),
      certificate_path: None,
      certificate_key_path: None,
      encryption_key,
      credential,
    }
  }

  fn update_body(
    id: &KeyProviderId,
    token_path: Option<String>,
  ) -> UpdateKeyProvider {
    UpdateKeyProvider {
      id: id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      password: None,
      certificate: None,
      certificate_key: None,
      encryption_key: None,
      token_path,
      certificate_path: None,
      certificate_key_path: None,
    }
  }

  let bootstrap = ek::create_encryption_key(disk_key_query("boot-a"))
    .await
    .unwrap();
  let bootstrap2 =
    ek::create_encryption_key(disk_key_query("boot-b"))
      .await
      .unwrap();

  // A provider created with an inline credential.
  let provider = kp::create_key_provider(provider_query(
    "vault-prov",
    Some(id_uuid(&bootstrap.id).unwrap()),
    Some(encrypted_data("kms")),
  ))
  .await
  .unwrap();
  assert!(provider.credential_set);
  assert_eq!(
    provider.encryption_key.as_ref().unwrap().0,
    bootstrap.id.0
  );
  assert!(provider.token_path.is_none());
  let stored = kp::get_key_provider_credential(&provider.id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored.key, "kms-key");
  assert_eq!(stored.data, "kms-data");

  // The bootstrap key is pinned by the wrapped credential.
  assert!(
    ek::encryption_key_in_use(crate::db::pool(), &bootstrap.id)
      .await
      .unwrap()
  );
  assert_eq!(
    kp::list_key_providers_by_encryption_key(&bootstrap.id)
      .await
      .unwrap()
      .len(),
    1
  );

  // Moving the credential onto another bootstrap key releases
  // the old one. Guarded on the envelope it replaces, like every
  // credential move.
  assert!(
    kp::update_key_provider_credential_if(
      &provider.id,
      &bootstrap2.id,
      encrypted_data("moved"),
      &stored.key,
    )
    .await
    .unwrap()
  );
  assert!(
    !ek::encryption_key_in_use(crate::db::pool(), &bootstrap.id)
      .await
      .unwrap()
  );
  assert!(
    ek::encryption_key_in_use(crate::db::pool(), &bootstrap2.id)
      .await
      .unwrap()
  );
  let stored = kp::get_key_provider_credential(&provider.id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored.data, "moved-data");

  // Switching back to a credential file clears the envelope...
  let cleared = kp::update_key_provider(
    update_body(
      &provider.id,
      Some(String::from("/var/lib/cicada/vault-token")),
    ),
    kp::UpdateCredential::Clear,
    false,
    false,
  )
  .await
  .unwrap();
  assert!(!cleared.credential_set);
  assert!(cleared.encryption_key.is_none());
  assert_eq!(
    cleared.token_path.as_deref(),
    Some("/var/lib/cicada/vault-token")
  );
  assert!(
    kp::get_key_provider_credential(&provider.id)
      .await
      .unwrap()
      .is_none()
  );
  assert!(
    !ek::encryption_key_in_use(crate::db::pool(), &bootstrap2.id)
      .await
      .unwrap()
  );

  // ...and switching back to inline clears the file path.
  let inlined = kp::update_key_provider(
    update_body(&provider.id, None),
    kp::UpdateCredential::Inline(
      bootstrap.id.clone(),
      encrypted_data("switched"),
    ),
    false,
    false,
  )
  .await
  .unwrap();
  assert!(inlined.credential_set);
  assert!(inlined.token_path.is_none());
  assert_eq!(
    inlined.encryption_key.as_ref().unwrap().0,
    bootstrap.id.0
  );

  // A remote key on the provider pins it: an active key blocks the
  // archive (handler, in_use), an archived one only the purge
  // (handler + database FK).
  assert!(
    !kp::key_provider_in_use(&provider.id, true).await.unwrap()
  );
  let mut remote_query = disk_key_query("remote-vault");
  remote_query.kind = EncryptionKeyKind::External;
  remote_query.path = None;
  remote_query.key = Some(String::from("secret/cicada/master"));
  remote_query.provider = Some(id_uuid(&provider.id).unwrap());
  let remote = ek::create_encryption_key(remote_query).await.unwrap();
  assert_eq!(remote.provider.as_ref().unwrap().0, provider.id.0);
  assert!(
    kp::key_provider_in_use(&provider.id, false).await.unwrap()
  );
  kp::delete_key_provider(provider.id.0.clone())
    .await
    .unwrap();
  kp::delete_key_provider(provider.id.0.clone())
    .await
    .expect_err("purge blocked while a key references the provider");
  assert!(
    kp::get_key_provider(&provider.id.0)
      .await
      .unwrap()
      .archived
      .is_some(),
    "the blocked purge leaves the provider archived"
  );
  let restored =
    kp::restore_key_provider(provider.id.clone()).await.unwrap();
  assert!(restored.archived.is_none());
  ek::delete_encryption_key(remote.id.0.clone())
    .await
    .unwrap();
  assert!(
    !kp::key_provider_in_use(&provider.id, false).await.unwrap()
  );
  assert!(kp::key_provider_in_use(&provider.id, true).await.unwrap());
  ek::delete_encryption_key(remote.id.0.clone())
    .await
    .unwrap();
  assert!(
    !kp::key_provider_in_use(&provider.id, true).await.unwrap()
  );

  // A key moves between providers of its kind (the KMS location
  // stays); the listing filter follows it.
  let before = kp::count_key_providers().await.unwrap();
  let provider2 = kp::create_key_provider(provider_query(
    "vault-prov-2",
    None,
    None,
  ))
  .await
  .unwrap();
  assert_eq!(kp::count_key_providers().await.unwrap(), before + 1);
  let mut remote_query = disk_key_query("remote-vault-2");
  remote_query.kind = EncryptionKeyKind::External;
  remote_query.path = None;
  remote_query.key = Some(String::from("secret/cicada/master-2"));
  remote_query.provider = Some(id_uuid(&provider.id).unwrap());
  let remote = ek::create_encryption_key(remote_query).await.unwrap();
  let moved = ek::update_encryption_key(
    cicada_client::api::write::UpdateEncryptionKey {
      cipher: None,
      id: remote.id.clone(),
      name: None,
      path: None,
      provider: Some(provider2.id.clone()),
      default: None,
    },
  )
  .await
  .unwrap();
  assert_eq!(moved.provider.as_ref().unwrap().0, provider2.id.0);
  assert_eq!(moved.key.as_deref(), Some("secret/cicada/master-2"));
  assert!(
    ek::list_all_encryption_keys(
      &[],
      Page::ALL,
      Default::default(),
      Some(&provider.id)
    )
    .await
    .unwrap()
    .is_empty()
  );
  assert_eq!(
    ek::list_all_encryption_keys(
      &[],
      Page::ALL,
      Default::default(),
      Some(&provider2.id)
    )
    .await
    .unwrap()
    .len(),
    1
  );
  assert!(
    !kp::key_provider_in_use(&provider.id, true).await.unwrap()
  );
  assert!(
    kp::key_provider_in_use(&provider2.id, true).await.unwrap()
  );

  // Providers turn up in search by name; archived ones do not.
  let found = query::search::search(
    String::from("vault-prov"),
    None,
    None,
    true,
  )
  .await
  .unwrap()
  .key_providers;
  assert!(found.iter().any(|p| p.id.0 == provider.id.0));
  assert!(found.iter().any(|p| p.id.0 == provider2.id.0));

  // Batch delete: archive, then purge, once the key is gone.
  ek::delete_encryption_key(remote.id.0.clone())
    .await
    .unwrap();
  ek::delete_encryption_key(remote.id.0.clone())
    .await
    .unwrap();
  let archived =
    kp::batch_delete_key_providers(vec![provider2.id.clone()])
      .await
      .unwrap();
  assert!(archived[0].archived.is_some());
  assert!(
    !query::search::search(
      String::from("vault-prov-2"),
      None,
      None,
      true
    )
    .await
    .unwrap()
    .key_providers
    .iter()
    .any(|p| p.id.0 == provider2.id.0)
  );
  assert_eq!(
    kp::list_archived_key_providers(&[], Page::ALL)
      .await
      .unwrap()
      .len(),
    1
  );
  kp::batch_delete_key_providers(vec![provider2.id.clone()])
    .await
    .unwrap();
  kp::get_key_provider(&provider2.id.0)
    .await
    .expect_err("purged key provider should be gone");
  assert_eq!(kp::count_key_providers().await.unwrap(), before);

  // Purging a bootstrap key is database-restricted (FK) while a
  // provider's credential still references it.
  ek::delete_encryption_key(bootstrap.id.0.clone())
    .await
    .unwrap();
  ek::delete_encryption_key(bootstrap.id.0.clone())
    .await
    .expect_err(
      "purge blocked while a credential references the key",
    );
  assert!(
    ek::get_encryption_key(&bootstrap.id.0)
      .await
      .unwrap()
      .archived
      .is_some(),
    "the blocked purge leaves the key archived"
  );
  ek::restore_encryption_key(bootstrap.id.clone())
    .await
    .unwrap();

  // A credential move is compare-and-swap on the envelope it read
  // (like every other envelope move): an UpdateKeyProvider that
  // stored a fresh credential in between is never silently
  // reverted to the old one.
  let cas = kp::create_key_provider(provider_query(
    "vault-cas",
    Some(id_uuid(&bootstrap.id).unwrap()),
    Some(encrypted_data("kms-cas")),
  ))
  .await
  .unwrap();
  let read = kp::get_key_provider_credential(&cas.id)
    .await
    .unwrap()
    .unwrap();
  // The concurrent credential update lands after the move read
  // the envelope it means to rewrap.
  assert!(
    kp::update_key_provider_credential_if(
      &cas.id,
      &bootstrap.id,
      encrypted_data("kms-cas-new"),
      &read.key,
    )
    .await
    .unwrap()
  );
  let refused =
    crate::api::write::key_provider::store_moved_credential(
      &cas.id,
      &bootstrap2.id,
      encrypted_data("kms-cas-moved"),
      &read.key,
    )
    .await
    .expect_err("a move from a stale read must not land");
  assert_eq!(refused.status, axum::http::StatusCode::CONFLICT);
  let current = kp::get_key_provider_credential(&cas.id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(
    current.data, "kms-cas-new-data",
    "the concurrent credential survives the refused move"
  );
  assert_eq!(
    kp::get_key_provider(&cas.id.0)
      .await
      .unwrap()
      .encryption_key
      .unwrap()
      .0,
    bootstrap.id.0
  );
  // Guarded on the envelope the row actually holds, it lands.
  let moved =
    crate::api::write::key_provider::store_moved_credential(
      &cas.id,
      &bootstrap2.id,
      encrypted_data("kms-cas-moved"),
      &current.key,
    )
    .await
    .unwrap();
  assert_eq!(moved.encryption_key.unwrap().0, bootstrap2.id.0);
  assert_eq!(
    kp::get_key_provider_credential(&cas.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    "kms-cas-moved-data"
  );
  kp::delete_key_provider(cas.id.0.clone()).await.unwrap();
  kp::delete_key_provider(cas.id.0).await.unwrap();

  // Endpoints never carry URL userinfo: a token pasted in as
  // `https://<token>@host` would ride along everywhere the
  // endpoint shows up (error messages, derived links), where a
  // credential never goes. 400 at create and at update, before
  // any connection is attempted.
  use cicada_client::api::write::CreateKeyProvider;
  use mogh_resolver::Resolve as _;
  let args = write_args(
    user_client("kp-endpoint-admin", true, Vec::new()).await,
  );
  let create_with_userinfo = |endpoint: &str| CreateKeyProvider {
    name: String::from("vault-userinfo"),
    kind: KeyProviderKind::Vault,
    endpoint: String::from(endpoint),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    credential: None,
    password: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: Some(String::from("/var/lib/cicada/vault-token")),
    certificate_path: None,
    certificate_key_path: None,
  };
  let refused =
    create_with_userinfo("https://token@vault.example.com")
      .resolve(&args)
      .await
      .expect_err("userinfo endpoints are refused");
  assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", refused.error)
      .contains("must not carry credentials"),
    "{:#}",
    refused.error
  );
  let mut update = update_body(&provider.id, None);
  update.endpoint =
    Some(String::from("https://user:password@vault.example.com"));
  let refused = update
    .resolve(&args)
    .await
    .expect_err("userinfo endpoints are refused");
  assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  assert_eq!(
    kp::get_key_provider(&provider.id.0).await.unwrap().endpoint,
    "http://127.0.0.1:8200",
    "the refused update leaves the endpoint alone"
  );

  // Bitwarden key providers need both credential parts inline,
  // a personal api key client id, and `password` is theirs alone:
  // 400s before the KMS is reached.
  let bitwarden_create =
    |credential_id: Option<&str>,
     credential: Option<&str>,
     password: Option<&str>,
     token_path: Option<&str>| {
      CreateKeyProvider {
        name: String::from("bw"),
        kind: KeyProviderKind::Bitwarden,
        endpoint: String::from("https://vw.example.com"),
        auth_endpoint: None,
        kms_id: None,
        credential_id: credential_id.map(String::from),
        credential: credential.map(String::from),
        certificate: None,
        certificate_key: None,
        password: password.map(String::from),
        encryption_key: credential.map(|_| bootstrap.id.clone()),
        token_path: token_path.map(String::from),
        certificate_path: None,
        certificate_key_path: None,
      }
    };
  let refused =
    bitwarden_create(Some("user.1"), Some("secret"), None, None)
      .resolve(&args)
      .await
      .expect_err("both parts are required inline");
  assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", refused.error)
      .contains("requires both 'credential'"),
    "{:#}",
    refused.error
  );
  let refused =
    bitwarden_create(None, None, None, Some("/run/secrets/bw.json"))
      .resolve(&args)
      .await
      .expect_err("the api key client id is required");
  assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", refused.error)
      .contains("requires 'credential_id'"),
    "{:#}",
    refused.error
  );
  let mut vault_with_password =
    create_with_userinfo("https://vault.example.com");
  vault_with_password.credential = Some(String::from("token"));
  vault_with_password.password = Some(String::from("nope"));
  vault_with_password.encryption_key = Some(bootstrap.id.clone());
  vault_with_password.token_path = None;
  let refused = vault_with_password
    .resolve(&args)
    .await
    .expect_err("password is Bitwarden only");
  assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", refused.error)
      .contains("'password' only applies to 'Bitwarden'"),
    "{:#}",
    refused.error
  );

  // Cleanup: the provider goes first (a bootstrap key purge is
  // blocked by the database while referenced).
  kp::delete_key_provider(provider.id.0.clone())
    .await
    .unwrap();
  kp::delete_key_provider(provider.id.0).await.unwrap();
  for key in [bootstrap.id, bootstrap2.id] {
    ek::delete_encryption_key(key.0.clone()).await.unwrap();
    ek::delete_encryption_key(key.0).await.unwrap();
  }
}
