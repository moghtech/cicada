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

  /// The database's refusal behind an error: SQLSTATE and
  /// constraint.
  fn db_refusal(
    err: &mogh_error::Error,
  ) -> Option<(String, Option<String>)> {
    err.error.chain().find_map(|cause| {
      let db =
        cause.downcast_ref::<sqlx::Error>()?.as_database_error()?;
      Some((
        db.code()?.into_owned(),
        db.constraint().map(String::from),
      ))
    })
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
    kp::ClearFields::default(),
    |_| Ok(()),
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
      None,
    ),
    kp::ClearFields::default(),
    |_| Ok(()),
  )
  .await
  .unwrap();
  assert!(inlined.credential_set);
  assert!(inlined.token_path.is_none());
  assert_eq!(
    inlined.encryption_key.as_ref().unwrap().0,
    bootstrap.id.0
  );

  // A credential keeping stored parts lands compare-and-swap on the
  // envelope they were read from: one replaced since (a concurrent
  // update) is a 409, rolling back the whole update.
  let mut renamed = update_body(&provider.id, None);
  renamed.name = Some(String::from("vault-prov-merged"));
  let err = kp::update_key_provider(
    renamed.clone(),
    kp::UpdateCredential::Inline(
      bootstrap.id.clone(),
      encrypted_data("merged"),
      Some(String::from("kms-key")),
    ),
    kp::ClearFields::default(),
    |_| Ok(()),
  )
  .await
  .expect_err("a stale envelope");
  assert_eq!(err.status, axum::http::StatusCode::CONFLICT);
  let unchanged = kp::get_key_provider(&provider.id.0).await.unwrap();
  assert_eq!(unchanged.name, "vault-prov");
  assert_eq!(
    kp::get_key_provider_credential(&provider.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    "switched-data"
  );
  let merged = kp::update_key_provider(
    renamed,
    kp::UpdateCredential::Inline(
      bootstrap.id.clone(),
      encrypted_data("merged"),
      Some(String::from("switched-key")),
    ),
    kp::ClearFields::default(),
    |_| Ok(()),
  )
  .await
  .unwrap();
  assert_eq!(merged.name, "vault-prov-merged");
  assert_eq!(
    kp::get_key_provider_credential(&provider.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    "merged-data"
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
  let err = kp::delete_key_provider(provider.id.0.clone())
    .await
    .expect_err("purge blocked while a key references the provider");
  // Refused by the key's ON DELETE RESTRICT reference (23001), not
  // by some other failure. The handler refuses first (400, see
  // `batch_delete_suite`); a purge that races past it maps to the
  // same 400 centrally.
  assert_eq!(
    db_refusal(&err),
    Some((
      String::from("23001"),
      Some(String::from("encryption_keys_provider_fkey"))
    ))
  );
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(err).status,
    axum::http::StatusCode::BAD_REQUEST
  );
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
  let err = kp::get_key_provider(&provider2.id.0)
    .await
    .expect_err("purged key provider should be gone");
  assert_eq!(err.status, axum::http::StatusCode::NOT_FOUND);
  assert_eq!(kp::count_key_providers().await.unwrap(), before);

  // Purging a bootstrap key is database-restricted (FK) while a
  // provider's credential still references it.
  ek::delete_encryption_key(bootstrap.id.0.clone())
    .await
    .unwrap();
  let err = ek::delete_encryption_key(bootstrap.id.0.clone())
    .await
    .expect_err(
      "purge blocked while a credential references the key",
    );
  // Refused by the credential's ON DELETE RESTRICT reference, a
  // 400 through the central mapper.
  assert_eq!(
    db_refusal(&err).map(|(code, _)| code).as_deref(),
    Some("23001")
  );
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(err).status,
    axum::http::StatusCode::BAD_REQUEST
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

  key_provider_clears_suite(&args).await;
}

/// UpdateKeyProvider clears: an empty string clears a credential
/// file path or an inline credential part (an absent field leaves
/// it unchanged), so one can be dropped without replacing the
/// whole credential. The merged result must still hold a usable
/// credential for the kind, and a certificate key path its
/// certificate path. Purges its own fixtures.
async fn key_provider_clears_suite(
  args: &crate::api::write::WriteArgs,
) {
  use cicada_client::{
    api::write::{CreateKeyProvider, UpdateKeyProvider},
    entities::key_provider::{
      KeyProviderId, KeyProviderKind, KeyProviderRecord,
    },
  };
  use mogh_resolver::Resolve as _;
  use secrecy::ExposeSecret as _;

  use crate::db::query::key_provider as kp;
  use crate::db::sql::new_id;

  fn update(id: &KeyProviderId) -> UpdateKeyProvider {
    UpdateKeyProvider {
      id: id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      credential: None,
      certificate: None,
      certificate_key: None,
      encryption_key: None,
      token_path: None,
      certificate_path: None,
      certificate_key_path: None,
    }
  }

  fn some(value: &str) -> Option<String> {
    Some(String::from(value))
  }

  fn ovh_create(name: &str) -> CreateKeyProvider {
    CreateKeyProvider {
      name: String::from(name),
      kind: KeyProviderKind::OvhKms,
      endpoint: String::from("https://eu-west-rbx.okms.ovh.net"),
      auth_endpoint: None,
      kms_id: some("0b0e0f00-0000-4000-8000-000000000000"),
      credential_id: None,
      credential: None,
      certificate: None,
      certificate_key: None,
      encryption_key: None,
      token_path: None,
      certificate_path: None,
      certificate_key_path: None,
    }
  }

  fn paths(
    provider: &KeyProviderRecord,
  ) -> (Option<&str>, Option<&str>, Option<&str>) {
    (
      provider.token_path.as_deref(),
      provider.certificate_path.as_deref(),
      provider.certificate_key_path.as_deref(),
    )
  }

  /// The decrypted inline credential parts: (token, certificate).
  async fn stored(
    id: &KeyProviderId,
  ) -> (Option<String>, Option<String>) {
    let provider = kp::get_key_provider(&id.0).await.unwrap();
    let credential =
      crate::encryption::key_provider::resolve_provider_credential(
        &provider,
      )
      .await
      .unwrap()
      .expect("inline credential stored");
    (
      credential.token.map(|t| t.expose_secret().to_string()),
      credential
        .certificate
        .map(|c| c.expose_secret().to_string()),
    )
  }

  async fn refused(
    update: UpdateKeyProvider,
    args: &crate::api::write::WriteArgs,
    message: &str,
  ) {
    let err = update.resolve(args).await.expect_err(message);
    assert_eq!(
      err.status,
      axum::http::StatusCode::BAD_REQUEST,
      "{message}: {:#}",
      err.error
    );
  }

  const TOKEN: &str = "/run/okms-token";
  const CERT: &str = "/run/okms.pem";
  const KEY: &str = "/run/okms.key";

  // OvhKms on credential files: every path set.
  let mut create = ovh_create("okms-clear-files");
  create.token_path = some(TOKEN);
  create.certificate_path = some(CERT);
  create.certificate_key_path = some(KEY);
  let files = create.resolve(args).await.unwrap();
  assert_eq!(paths(&files), (Some(TOKEN), Some(CERT), Some(KEY)));

  // Absent fields leave the paths unchanged.
  let mut rename = update(&files.id);
  rename.name = some("okms-clear-files-2");
  let renamed = rename.resolve(args).await.unwrap();
  assert_eq!(paths(&renamed), (Some(TOKEN), Some(CERT), Some(KEY)));

  // Dropping the key path (the certificate PEM now combined).
  let mut body = update(&files.id);
  body.certificate_path = some(CERT);
  body.certificate_key_path = some("");
  let combined = body.resolve(args).await.unwrap();
  assert_eq!(paths(&combined), (Some(TOKEN), Some(CERT), None));

  // Dropping the token path: mTLS only.
  let mut body = update(&files.id);
  body.token_path = some("  ");
  let mtls = body.resolve(args).await.unwrap();
  assert_eq!(paths(&mtls), (None, Some(CERT), None));
  assert!(!mtls.credential_set);

  // Clearing the last credential file is refused.
  let mut body = update(&files.id);
  body.certificate_path = some("");
  refused(body, args, "a provider without a credential").await;

  // So is a key path left without its certificate path.
  let mut body = update(&files.id);
  body.token_path = some(TOKEN);
  body.certificate_key_path = some(KEY);
  body.resolve(args).await.unwrap();
  let mut body = update(&files.id);
  body.certificate_path = some("");
  refused(body, args, "a key path without its certificate path")
    .await;
  assert_eq!(
    paths(&kp::get_key_provider(&files.id.0).await.unwrap()),
    (Some(TOKEN), Some(CERT), Some(KEY)),
    "the refused updates leave the paths alone"
  );

  // Both certificate paths dropped together: token only.
  let mut body = update(&files.id);
  body.certificate_path = some("");
  body.certificate_key_path = some("");
  let token_only = body.resolve(args).await.unwrap();
  assert_eq!(paths(&token_only), (Some(TOKEN), None, None));

  // Two concurrent updates each clearing one credential file pass
  // their check against their own read: the updated row is checked
  // again before the commit. Here the certificate path clear
  // commits between the token path clear's read and its update.
  let mut body = update(&files.id);
  body.certificate_path = some(CERT);
  body.resolve(args).await.unwrap();
  sqlx::query(
    "UPDATE key_providers SET certificate_path = NULL WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&files.id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  let err = kp::update_key_provider(
    update(&files.id),
    kp::UpdateCredential::Keep,
    kp::ClearFields {
      token_path: true,
      ..Default::default()
    },
    crate::api::write::key_provider::validate_updated_provider,
  )
  .await
  .expect_err("the merged update leaves no credential");
  assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
  assert_eq!(
    paths(&kp::get_key_provider(&files.id.0).await.unwrap()),
    (Some(TOKEN), None, None),
    "the refused update rolls back"
  );

  // Vault / Barbican need their token file.
  let vault_files =
    kp::create_key_provider(kp::CreateKeyProviderQuery {
      id: new_id(),
      name: String::from("vault-clear-files"),
      kind: KeyProviderKind::Vault,
      endpoint: String::from("http://127.0.0.1:8200"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: some("/var/lib/cicada/vault-token"),
      certificate_path: None,
      certificate_key_path: None,
      encryption_key: None,
      credential: None,
    })
    .await
    .unwrap();
  let mut body = update(&vault_files.id);
  body.token_path = some("");
  refused(body, args, "a Vault provider without its token file")
    .await;

  // OvhKms with an inline token + certificate.
  let bootstrap = seeded_memory_key("kp-clear-boot", 73).await;
  let mut create = ovh_create("okms-clear-inline");
  create.credential = some("token-1");
  create.certificate = some("CERT-1");
  create.certificate_key = some("KEY-1");
  create.encryption_key = Some(bootstrap.id.clone());
  let inline = create.resolve(args).await.unwrap();
  assert!(inline.credential_set);
  assert_eq!(
    stored(&inline.id).await,
    (some("token-1"), some("CERT-1\nKEY-1"))
  );

  // A partial update keeps the other stored part...
  let mut body = update(&inline.id);
  body.credential = some("token-2");
  body.resolve(args).await.unwrap();
  assert_eq!(
    stored(&inline.id).await,
    (some("token-2"), some("CERT-1\nKEY-1"))
  );

  // ...unless the request clears it: a new token, no certificate.
  let mut body = update(&inline.id);
  body.credential = some("token-3");
  body.certificate = some("");
  body.resolve(args).await.unwrap();
  assert_eq!(stored(&inline.id).await, (some("token-3"), None));

  // A certificate added back keeps the token; then clearing the
  // token alone keeps the certificate, re-encrypted.
  let mut body = update(&inline.id);
  body.certificate = some("CERT-2");
  body.resolve(args).await.unwrap();
  assert_eq!(
    stored(&inline.id).await,
    (some("token-3"), some("CERT-2"))
  );
  let mut body = update(&inline.id);
  body.credential = some("");
  let cleared = body.resolve(args).await.unwrap();
  assert!(cleared.credential_set);
  assert_eq!(stored(&inline.id).await, (None, some("CERT-2")));

  // Clearing the last part is refused.
  let mut body = update(&inline.id);
  body.certificate = some("");
  refused(body, args, "an inline provider without a credential")
    .await;
  assert_eq!(stored(&inline.id).await, (None, some("CERT-2")));

  // A cleared path alone does not switch the provider to files.
  let mut body = update(&inline.id);
  body.token_path = some("");
  let kept = body.resolve(args).await.unwrap();
  assert!(kept.credential_set);
  assert_eq!(paths(&kept), (None, None, None));
  assert_eq!(stored(&inline.id).await, (None, some("CERT-2")));

  // A Vault token is the whole inline credential: clearing it
  // (without switching to a file) is refused before any decrypt.
  let vault_inline =
    kp::create_key_provider(kp::CreateKeyProviderQuery {
      id: new_id(),
      name: String::from("vault-clear-inline"),
      kind: KeyProviderKind::Vault,
      endpoint: String::from("http://127.0.0.1:8200"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: None,
      certificate_path: None,
      certificate_key_path: None,
      encryption_key: Some(
        crate::db::sql::id_uuid(&bootstrap.id).unwrap(),
      ),
      credential: Some(encrypted_data("vault-clear")),
    })
    .await
    .unwrap();
  let mut body = update(&vault_inline.id);
  body.credential = some("");
  refused(body, args, "a Vault provider without its token").await;
  assert!(
    kp::get_key_provider(&vault_inline.id.0)
      .await
      .unwrap()
      .credential_set
  );

  for provider in
    [files.id, vault_files.id, inline.id, vault_inline.id]
  {
    kp::delete_key_provider(provider.0.clone()).await.unwrap();
    kp::delete_key_provider(provider.0).await.unwrap();
  }
  purge_key(&bootstrap.id).await;
}
