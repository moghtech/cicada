use super::*;

/// Key providers at the query layer: inline KMS credentials are
/// stored atomically with the row, read back as the envelope,
/// moved between bootstrap keys, cleared on the switch back to
/// files, and counted by the bootstrap key's usage; keys pin
/// their provider (archived included) and the database restricts
/// purging a referenced provider or bootstrap key.
pub(super) async fn key_providers_suite() {
  use cicada_client::{
    api::write::UpdateProvider,
    entities::{
      EncryptedData,
      encryption_key::EncryptionKeyKind,
      provider::{ProviderId, ProviderKind},
    },
  };

  use crate::db::query::{encryption_key as ek, provider as kp};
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
  ) -> kp::CreateProviderQuery {
    kp::CreateProviderQuery {
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      id: new_id(),
      name: name.to_string(),
      kind: ProviderKind::Vault,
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
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    }
  }

  fn update_body(
    id: &ProviderId,
    token_path: Option<String>,
  ) -> UpdateProvider {
    UpdateProvider {
      clear_credential: None,
      cache_ttl_secs: None,
      poll_interval_secs: None,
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
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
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
  let provider = kp::create_provider(provider_query(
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
  let stored = kp::get_provider_credential(&provider.id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored.key, "kms-key");
  assert_eq!(stored.data, encrypted_data("kms").data);

  // The bootstrap key is pinned by the wrapped credential.
  assert!(
    ek::encryption_key_in_use(crate::db::pool(), &bootstrap.id)
      .await
      .unwrap()
  );
  assert_eq!(
    kp::list_providers_by_encryption_key(&bootstrap.id)
      .await
      .unwrap()
      .len(),
    1
  );

  // Moving the credential onto another bootstrap key releases
  // the old one. Guarded on the envelope it replaces, like every
  // credential move.
  assert!(
    kp::update_provider_credential_if(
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
  let stored = kp::get_provider_credential(&provider.id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored.data, encrypted_data("moved").data);

  // Switching back to a credential file clears the envelope...
  let cleared = kp::update_provider(
    update_body(
      &provider.id,
      Some(String::from("/var/lib/cicada/vault-token")),
    ),
    kp::UpdateCredential::Clear,
    kp::ClearFields::default(),
    |_, _| Ok(()),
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
    kp::get_provider_credential(&provider.id)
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
  let inlined = kp::update_provider(
    update_body(&provider.id, None),
    kp::UpdateCredential::Inline(
      bootstrap.id.clone(),
      encrypted_data("switched"),
      None,
    ),
    kp::ClearFields::default(),
    |_, _| Ok(()),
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
  let err = kp::update_provider(
    renamed.clone(),
    kp::UpdateCredential::Inline(
      bootstrap.id.clone(),
      encrypted_data("merged"),
      Some(String::from("kms-key")),
    ),
    kp::ClearFields::default(),
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .expect_err("a stale envelope");
  assert_eq!(err.status, axum::http::StatusCode::CONFLICT);
  let unchanged = kp::get_provider(&provider.id.0).await.unwrap();
  assert_eq!(unchanged.name, "vault-prov");
  assert_eq!(
    kp::get_provider_credential(&provider.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    encrypted_data("switched").data
  );
  let merged = kp::update_provider(
    renamed,
    kp::UpdateCredential::Inline(
      bootstrap.id.clone(),
      encrypted_data("merged"),
      Some(String::from("switched-key")),
    ),
    kp::ClearFields::default(),
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .unwrap();
  assert_eq!(merged.name, "vault-prov-merged");
  assert_eq!(
    kp::get_provider_credential(&provider.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    encrypted_data("merged").data
  );

  // A remote key on the provider pins it: an active key blocks the
  // archive, an archived one only the purge (both checked in the
  // delete's transaction, under the provider's lock), and the
  // database FK backs the purge refusal.
  assert!(!kp::provider_in_use(&provider.id, true).await.unwrap());
  let mut remote_query = disk_key_query("remote-vault");
  remote_query.kind = EncryptionKeyKind::External;
  remote_query.path = None;
  remote_query.key = Some(String::from("secret/cicada/master"));
  remote_query.provider = Some(id_uuid(&provider.id).unwrap());
  let remote = ek::create_encryption_key(remote_query).await.unwrap();
  assert_eq!(remote.provider.as_ref().unwrap().0, provider.id.0);
  assert!(kp::provider_in_use(&provider.id, false).await.unwrap());
  let err = kp::delete_provider(provider.id.0.clone())
    .await
    .expect_err("archive blocked while an active key lives on it");
  assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", err.error).contains("still has encryption keys"),
    "{:#}",
    err.error
  );
  assert!(
    kp::get_provider(&provider.id.0)
      .await
      .unwrap()
      .archived
      .is_none()
  );
  // Archived under the key anyway (a raw write, nothing the api
  // does), the purge is refused by the same check, naming the key
  // as archived or not.
  sqlx::query("UPDATE providers SET archived = now() WHERE id = $1")
    .bind(id_uuid(&provider.id).unwrap())
    .execute(crate::db::pool())
    .await
    .unwrap();
  let err = kp::delete_provider(provider.id.0.clone())
    .await
    .expect_err("purge blocked while a key references the provider");
  assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
  // And past every check, the key's ON DELETE RESTRICT reference
  // refuses it (23001), which maps to the same 400 centrally.
  let err: mogh_error::Error = mogh_error::anyhow::Error::from(
    sqlx::query("DELETE FROM providers WHERE id = $1")
      .bind(id_uuid(&provider.id).unwrap())
      .execute(crate::db::pool())
      .await
      .unwrap_err(),
  )
  .into();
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
    kp::get_provider(&provider.id.0)
      .await
      .unwrap()
      .archived
      .is_some(),
    "the blocked purge leaves the provider archived"
  );
  let restored =
    kp::restore_provider(provider.id.clone()).await.unwrap();
  assert!(restored.archived.is_none());
  ek::delete_encryption_key(remote.id.0.clone())
    .await
    .unwrap();
  assert!(!kp::provider_in_use(&provider.id, false).await.unwrap());
  assert!(kp::provider_in_use(&provider.id, true).await.unwrap());
  ek::delete_encryption_key(remote.id.0.clone())
    .await
    .unwrap();
  assert!(!kp::provider_in_use(&provider.id, true).await.unwrap());

  // A key moves between providers of its kind (the KMS location
  // stays); the listing filter follows it.
  let before = kp::count_providers(None).await.unwrap();
  let provider2 =
    kp::create_provider(provider_query("vault-prov-2", None, None))
      .await
      .unwrap();
  assert_eq!(kp::count_providers(None).await.unwrap(), before + 1);
  let mut remote_query = disk_key_query("remote-vault-2");
  remote_query.kind = EncryptionKeyKind::External;
  remote_query.path = None;
  remote_query.key = Some(String::from("secret/cicada/master-2"));
  remote_query.provider = Some(id_uuid(&provider.id).unwrap());
  let remote = ek::create_encryption_key(remote_query).await.unwrap();
  let moved = ek::update_encryption_key(
    cicada_client::api::write::UpdateEncryptionKey {
      kms: None,
      cipher: None,
      id: remote.id.clone(),
      name: None,
      path: None,
      provider: Some(provider2.id.clone()),
      default: None,
      app: None,
      parts: None,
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
      Some(&provider.id),
      None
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
      Some(&provider2.id),
      None
    )
    .await
    .unwrap()
    .len(),
    1
  );
  assert!(!kp::provider_in_use(&provider.id, true).await.unwrap());
  assert!(kp::provider_in_use(&provider2.id, true).await.unwrap());

  // Providers turn up in search by name; archived ones do not.
  let found = query::search::search(
    String::from("vault-prov"),
    None,
    None,
    true,
  )
  .await
  .unwrap()
  .providers;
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
    kp::batch_delete_providers(vec![provider2.id.clone()])
      .await
      .unwrap();
  assert!(archived.deleted[0].archived.is_some());
  assert!(
    !query::search::search(
      String::from("vault-prov-2"),
      None,
      None,
      true
    )
    .await
    .unwrap()
    .providers
    .iter()
    .any(|p| p.id.0 == provider2.id.0)
  );
  assert_eq!(
    kp::list_archived_providers(&[], Page::ALL, None)
      .await
      .unwrap()
      .len(),
    1
  );
  kp::batch_delete_providers(vec![provider2.id.clone()])
    .await
    .unwrap();
  let err = kp::get_provider(&provider2.id.0)
    .await
    .expect_err("purged key provider should be gone");
  assert_eq!(err.status, axum::http::StatusCode::NOT_FOUND);
  assert_eq!(kp::count_providers(None).await.unwrap(), before);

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
  // (like every other envelope move): an UpdateProvider that
  // stored a fresh credential in between is never silently
  // reverted to the old one.
  let cas = kp::create_provider(provider_query(
    "vault-cas",
    Some(id_uuid(&bootstrap.id).unwrap()),
    Some(encrypted_data("kms-cas")),
  ))
  .await
  .unwrap();
  let read =
    kp::get_provider_credential(&cas.id).await.unwrap().unwrap();
  // The concurrent credential update lands after the move read
  // the envelope it means to rewrap.
  assert!(
    kp::update_provider_credential_if(
      &cas.id,
      &bootstrap.id,
      encrypted_data("kms-cas-new"),
      &read.key,
    )
    .await
    .unwrap()
  );
  let refused = crate::encryption::store_moved_credential(
    &cas,
    &bootstrap2.id,
    encrypted_data("kms-cas-moved"),
    &read.key,
  )
  .await
  .expect_err("a move from a stale read must not land");
  assert_eq!(refused.status, axum::http::StatusCode::CONFLICT);
  let current =
    kp::get_provider_credential(&cas.id).await.unwrap().unwrap();
  assert_eq!(
    current.data,
    encrypted_data("kms-cas-new").data,
    "the concurrent credential survives the refused move"
  );
  assert_eq!(
    kp::get_provider(&cas.id.0)
      .await
      .unwrap()
      .encryption_key
      .unwrap()
      .0,
    bootstrap.id.0
  );
  // Guarded on the envelope the row actually holds, it lands.
  crate::encryption::store_moved_credential(
    &cas,
    &bootstrap2.id,
    encrypted_data("kms-cas-moved"),
    &current.key,
  )
  .await
  .unwrap();
  let moved = kp::get_provider(&cas.id.0).await.unwrap();
  assert_eq!(moved.encryption_key.unwrap().0, bootstrap2.id.0);
  assert_eq!(
    kp::get_provider_credential(&cas.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    encrypted_data("kms-cas-moved").data
  );
  kp::delete_provider(cas.id.0.clone()).await.unwrap();
  kp::delete_provider(cas.id.0).await.unwrap();

  // Endpoints never carry URL userinfo: a token pasted in as
  // `https://<token>@host` would ride along everywhere the
  // endpoint shows up (error messages, derived links), where a
  // credential never goes. 400 at create and at update, before
  // any connection is attempted.
  use cicada_client::api::write::CreateProvider;
  use mogh_resolver::Resolve as _;
  let args = write_args(admin_client("kp-endpoint-admin").await);
  let create_with_userinfo = |endpoint: &str| CreateProvider {
    cache_ttl_secs: None,
    poll_interval_secs: None,
    name: String::from("vault-userinfo"),
    kind: ProviderKind::Vault,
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
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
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
    kp::get_provider(&provider.id.0).await.unwrap().endpoint,
    "http://127.0.0.1:8200",
    "the refused update leaves the endpoint alone"
  );

  // Cleanup: the provider goes first (a bootstrap key purge is
  // blocked by the database while referenced).
  kp::delete_provider(provider.id.0.clone()).await.unwrap();
  kp::delete_provider(provider.id.0).await.unwrap();
  for key in [bootstrap.id, bootstrap2.id] {
    ek::delete_encryption_key(key.0.clone()).await.unwrap();
    ek::delete_encryption_key(key.0).await.unwrap();
  }

  key_provider_clears_suite(&args).await;
}

/// UpdateProvider clears: an empty string clears a credential
/// file path or an inline credential part (an absent field leaves
/// it unchanged), so one can be dropped without replacing the
/// whole credential. The merged result must still hold a usable
/// credential for the kind, and a certificate key path its
/// certificate path. Purges its own fixtures.
async fn key_provider_clears_suite(
  args: &crate::api::write::WriteArgs,
) {
  use cicada_client::{
    api::write::{CreateProvider, UpdateProvider},
    entities::provider::{ProviderId, ProviderKind, ProviderRecord},
  };
  use mogh_resolver::Resolve as _;
  use secrecy::ExposeSecret as _;

  use crate::db::query::provider as kp;
  use crate::db::sql::new_id;

  fn update(id: &ProviderId) -> UpdateProvider {
    UpdateProvider {
      clear_credential: None,
      cache_ttl_secs: None,
      poll_interval_secs: None,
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
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    }
  }

  fn some(value: &str) -> Option<String> {
    Some(String::from(value))
  }

  fn ovh_create(name: &str) -> CreateProvider {
    CreateProvider {
      cache_ttl_secs: None,
      poll_interval_secs: None,
      name: String::from(name),
      kind: ProviderKind::OvhKms,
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
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    }
  }

  fn paths(
    provider: &ProviderRecord,
  ) -> (Option<&str>, Option<&str>, Option<&str>) {
    (
      provider.token_path.as_deref(),
      provider.certificate_path.as_deref(),
      provider.certificate_key_path.as_deref(),
    )
  }

  /// The decrypted inline credential parts: (token, certificate).
  async fn stored(
    id: &ProviderId,
  ) -> (Option<String>, Option<String>) {
    let provider = kp::get_provider(&id.0).await.unwrap();
    let credential =
      crate::providers::resolve_key_credential(&provider)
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
    update: UpdateProvider,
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
    paths(&kp::get_provider(&files.id.0).await.unwrap()),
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
    "UPDATE providers SET certificate_path = NULL WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&files.id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  let err = kp::update_provider(
    update(&files.id),
    kp::UpdateCredential::Keep,
    kp::ClearFields {
      token_path: true,
      ..Default::default()
    },
    |_, _| Ok(()),
    crate::api::write::provider::validate_updated_provider,
  )
  .await
  .expect_err("the merged update leaves no credential");
  // The table's CHECK (providers_credential_required) refuses it
  // first, which the dispatcher maps to the same 400.
  assert_eq!(
    crate::db::sql::conflict_on_unique_violation(err).status,
    axum::http::StatusCode::BAD_REQUEST
  );
  assert_eq!(
    paths(&kp::get_provider(&files.id.0).await.unwrap()),
    (Some(TOKEN), None, None),
    "the refused update rolls back"
  );

  // Vault / Barbican need their token file.
  let vault_files = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("vault-clear-files"),
    kind: ProviderKind::Vault,
    endpoint: String::from("http://127.0.0.1:8200"),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    token_path: some("/var/lib/cicada/vault-token"),
    certificate_path: None,
    certificate_key_path: None,
    encryption_key: None,
    credential: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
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
  let vault_inline = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: new_id(),
    name: String::from("vault-clear-inline"),
    kind: ProviderKind::Vault,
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
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  let mut body = update(&vault_inline.id);
  body.credential = some("");
  refused(body, args, "a Vault provider without its token").await;
  assert!(
    kp::get_provider(&vault_inline.id.0)
      .await
      .unwrap()
      .credential_set
  );

  for provider in
    [files.id, vault_files.id, inline.id, vault_inline.id]
  {
    kp::delete_provider(provider.0.clone()).await.unwrap();
    kp::delete_provider(provider.0).await.unwrap();
  }
  purge_key(&bootstrap.id).await;
}

/// Bootstrap keys of any kind, loops refused. An External key's
/// provider can be bootstrapped by another External key, chaining
/// providers (D -> P1 <- K1 -> P2 <- K2 here: K1 lives on P1, which
/// D bootstraps, and bootstraps P2, which K2 lives on). A change
/// closing a loop is refused by the `ensure_acyclic_key_chain`
/// trigger whichever writer makes it (400 through the central
/// mapping), and by the handlers' pre-check before any work: a
/// key-wide rotation moves nothing. Purges its own fixtures.
pub(super) async fn key_chain_suite() {
  use cicada_client::{
    api::write::{
      CreateProvider, RotateEncryptionKey, UpdateEncryptionKey,
      UpdateProviderEncryptionKey,
    },
    entities::{
      encryption_key::{EncryptionKeyKind, EncryptionKeyRecord},
      provider::{ProviderKind, ProviderRecord},
    },
  };
  use mogh_resolver::Resolve as _;

  use crate::db::query::{encryption_key as ek, provider as kp};
  use crate::db::sql::{
    conflict_on_unique_violation, id_uuid, new_id,
  };
  use crate::encryption::encryption_keys;

  async fn provider(
    name: &str,
    bootstrap: &EncryptionKeyRecord,
  ) -> ProviderRecord {
    kp::create_provider(kp::CreateProviderQuery {
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from(name),
      kind: ProviderKind::Vault,
      endpoint: String::from("http://127.0.0.1:8200"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: None,
      certificate_path: None,
      certificate_key_path: None,
      encryption_key: Some(id_uuid(&bootstrap.id).unwrap()),
      credential: Some(encrypted_data(name)),
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    })
    .await
    .unwrap()
  }

  /// An External key on `provider`, its material seeded as if
  /// loaded from the KMS.
  async fn external_key(
    name: &str,
    provider: &ProviderRecord,
    byte: u8,
  ) -> EncryptionKeyRecord {
    let key =
      ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
        kind: EncryptionKeyKind::External,
        path: None,
        key: Some(format!("secret/cicada/{name}")),
        provider: Some(id_uuid(&provider.id).unwrap()),
        ..disk_key_query(name)
      })
      .await
      .unwrap();
    encryption_keys()
      .insert(
        &key.id.0,
        mogh_encryption::Key::from_bytes(&mut [byte; 32]),
        Default::default(),
      )
      .unwrap();
    key
  }

  /// The trigger's refusal: SQLSTATE 23514 on the chain
  /// constraint, a 400 naming the looping key once mapped.
  fn loop_refused(err: mogh_error::Error, looped: &str) {
    let refusal = err.error.chain().find_map(|cause| {
      let db =
        cause.downcast_ref::<sqlx::Error>()?.as_database_error()?;
      Some((
        db.code()?.into_owned(),
        db.constraint().map(String::from),
      ))
    });
    assert_eq!(
      refusal,
      Some((
        String::from("23514"),
        Some(String::from("encryption_key_chain_acyclic"))
      )),
      "{:#}",
      err.error
    );
    let mapped = conflict_on_unique_violation(err);
    assert_eq!(mapped.status, axum::http::StatusCode::BAD_REQUEST);
    assert!(
      format!("{:#}", mapped.error)
        .contains(&format!("Encryption key '{looped}' would load")),
      "{:#}",
      mapped.error
    );
  }

  let root = seeded_memory_key("chain-root", 91).await;
  let p1 = provider("chain-p1", &root).await;
  let k1 = external_key("chain-k1", &p1, 92).await;
  // Chained: P2's credential under an External key.
  let p2 = provider("chain-p2", &k1).await;
  let k2 = external_key("chain-k2", &p2, 93).await;

  // The pre-check walk: a key's chain passes its own provider and
  // every provider behind it, never one in front of it.
  assert_eq!(
    kp::key_chain_reaches_provider(
      &k2.id,
      std::slice::from_ref(&p1.id)
    )
    .await
    .unwrap()
    .as_deref(),
    Some("chain-p1")
  );
  assert_eq!(
    kp::key_chain_reaches_provider(
      &k1.id,
      std::slice::from_ref(&p2.id)
    )
    .await
    .unwrap(),
    None
  );
  assert_eq!(
    kp::key_chain_reaches_provider(
      &root.id,
      &[p1.id.clone(), p2.id.clone()]
    )
    .await
    .unwrap(),
    None
  );

  // The trigger, at the query layer (no handler pre-check): P1
  // under K1, which lives on P1 ...
  let err = kp::update_provider_credential_if(
    &p1.id,
    &k1.id,
    encrypted_data("chain-p1-self"),
    "chain-p1-key",
  )
  .await
  .expect_err("a key bootstrapping its own provider");
  loop_refused(err, "chain-k1");
  // ... P1 under K2, whose chain runs through P1 ...
  let err = kp::update_provider_credential_if(
    &p1.id,
    &k2.id,
    encrypted_data("chain-p1-loop"),
    "chain-p1-key",
  )
  .await
  .expect_err("a two provider loop");
  loop_refused(err, "chain-k2");
  // ... and K1 moved onto P2, which K1 bootstraps.
  let err = ek::update_encryption_key(UpdateEncryptionKey {
    provider: Some(p2.id.clone()),
    ..set_default_key(&k1.id, false)
  })
  .await
  .expect_err("a key moved behind itself");
  loop_refused(err, "chain-k1");
  // Nothing landed.
  assert_eq!(
    kp::get_provider(&p1.id.0)
      .await
      .unwrap()
      .encryption_key
      .unwrap()
      .0,
    root.id.0
  );
  assert_eq!(
    ek::get_encryption_key(&k1.id.0)
      .await
      .unwrap()
      .provider
      .unwrap()
      .0,
    p1.id.0
  );
  // A change that keeps the chain open lands: P2 onto the root and
  // back behind K1.
  assert!(
    kp::update_provider_credential_if(
      &p2.id,
      &root.id,
      encrypted_data("chain-p2-root"),
      "chain-p2-key",
    )
    .await
    .unwrap()
  );
  assert!(
    kp::update_provider_credential_if(
      &p2.id,
      &k1.id,
      encrypted_data("chain-p2-back"),
      "chain-p2-root-key",
    )
    .await
    .unwrap()
  );

  // The handlers refuse before any work.
  let args = write_args(
    user_client("key-chain-admin", true, Vec::new()).await,
  );
  let err = UpdateProviderEncryptionKey {
    id: p1.id.clone(),
    encryption_key: k2.id.clone(),
  }
  .resolve(&args)
  .await
  .expect_err("a bootstrap key loading through the provider");
  assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", err.error)
      .contains("loads through provider 'chain-p1'"),
    "{:#}",
    err.error
  );
  // A key-wide rotation of the root onto K1 would move P1's
  // credential under K1, which lives on P1: refused up front, and
  // nothing moved.
  let err = RotateEncryptionKey {
    from: root.id.clone(),
    to: k1.id.clone(),
  }
  .resolve(&args)
  .await
  .expect_err("a rotation closing a loop");
  assert_eq!(err.status, axum::http::StatusCode::BAD_REQUEST);
  assert!(
    format!("{:#}", err.error)
      .contains("loads through provider 'chain-p1'"),
    "{:#}",
    err.error
  );
  let untouched =
    kp::get_provider_credential(&p1.id).await.unwrap().unwrap();
  assert_eq!(untouched.data, encrypted_data("chain-p1").data);

  // Any kind bootstraps through the handlers: a Database key on
  // create (refused before), then an External key (K2, at the end
  // of the chain) on a move, which decrypts through the chain.
  let database =
    ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
      kind: EncryptionKeyKind::Database,
      path: None,
      key: Some(String::from("placeholder")),
      ..disk_key_query("chain-database")
    })
    .await
    .unwrap();
  encryption_keys()
    .insert(
      &database.id.0,
      mogh_encryption::Key::from_bytes(&mut [94; 32]),
      Default::default(),
    )
    .unwrap();
  let okms = CreateProvider {
    cache_ttl_secs: None,
    poll_interval_secs: None,
    name: String::from("chain-okms"),
    kind: ProviderKind::OvhKms,
    endpoint: String::from("https://eu-west-rbx.okms.ovh.net"),
    auth_endpoint: None,
    kms_id: Some(String::from(
      "0b0e0f00-0000-4000-8000-000000000000",
    )),
    credential_id: None,
    credential: Some(String::from("chain-token")),
    certificate: None,
    certificate_key: None,
    encryption_key: Some(database.id.clone()),
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(okms.encryption_key.as_ref().unwrap().0, database.id.0);
  let okms = UpdateProviderEncryptionKey {
    id: okms.id.clone(),
    encryption_key: k2.id.clone(),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(okms.encryption_key.as_ref().unwrap().0, k2.id.0);
  let credential = crate::providers::resolve_key_credential(&okms)
    .await
    .unwrap()
    .unwrap();
  {
    use secrecy::ExposeSecret as _;
    assert_eq!(
      credential.token.unwrap().expose_secret(),
      "chain-token"
    );
  }

  // ==== Two writers, each closing one half of a loop ====
  //
  // Each write alone keeps the chain open; the two together close
  // it. The trigger's advisory lock makes the second wait for the
  // first's commit, and its check, a statement after the lock, reads
  // a snapshot with that commit: the second is refused. (Without the
  // lock, with the check before it, or with one snapshot for the
  // whole function, both would commit the loop.) Shown with one
  // side's transaction held open while the other runs into the lock.

  // Two providers, each to be moved under the other's key: P3 under
  // K4 (K3 -> P3 -> K4 -> P4 -> root) is open, P4 under K3 (K4 ->
  // P4 -> K3 -> P3 -> root) is open, both close K3 -> P3 -> K4 ->
  // P4 -> K3.
  let p3 = provider("chain-p3", &root).await;
  let k3 = external_key("chain-k3", &p3, 95).await;
  let p4 = provider("chain-p4", &root).await;
  let k4 = external_key("chain-k4", &p4, 96).await;
  let mut first = crate::db::pool().begin().await.unwrap();
  sqlx::query(
    "UPDATE providers SET encryption_key = $1 WHERE id = $2",
  )
  .bind(id_uuid(&k4.id).unwrap())
  .bind(id_uuid(&p3.id).unwrap())
  .execute(&mut *first)
  .await
  .unwrap();
  let second = tokio::spawn({
    let (p4, k3) = (p4.id.clone(), k3.id.clone());
    async move {
      kp::update_provider_credential_if(
        &p4,
        &k3,
        encrypted_data("chain-p4-loop"),
        "chain-p4-key",
      )
      .await
    }
  });
  assert_blocked(
    &second,
    &[backend_pid(&mut first).await],
    "the second half of a provider loop",
  )
  .await;
  first.commit().await.unwrap();
  loop_refused(
    second.await.unwrap().expect_err("the loop's second half"),
    "chain-k3",
  );
  assert_eq!(
    kp::get_provider(&p4.id.0)
      .await
      .unwrap()
      .encryption_key
      .unwrap()
      .0,
    root.id.0,
    "the second half did not land"
  );

  // A share row (a re-split's INSERT) closing the other half: P5
  // moved under the Split key S (X -> P5 -> S, S has no part yet)
  // is open, S split onto X (S -> X -> P5 -> root) is open, both
  // close S -> X -> P5 -> S.
  let p5 = provider("chain-p5", &root).await;
  let x = external_key("chain-x", &p5, 97).await;
  let split =
    ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
      kind: EncryptionKeyKind::Split,
      path: None,
      ..disk_key_query("chain-split")
    })
    .await
    .unwrap();
  let mut first = crate::db::pool().begin().await.unwrap();
  sqlx::query(
    "UPDATE providers SET encryption_key = $1 WHERE id = $2",
  )
  .bind(id_uuid(&split.id).unwrap())
  .bind(id_uuid(&p5.id).unwrap())
  .execute(&mut *first)
  .await
  .unwrap();
  let second = tokio::spawn({
    let (split, x) = (split.id.clone(), x.id.clone());
    async move {
      use crate::db::query::encryption_key_part as ekp;
      let mut tx = crate::db::pool().begin().await?;
      ekp::insert_shares(
        &mut tx,
        id_uuid(&split)?,
        &[ekp::NewShare {
          id: new_id(),
          encryption_key: x,
          envelope: encrypted_data("chain-split-share"),
        }],
      )
      .await?;
      Ok::<_, mogh_error::Error>(tx.commit().await?)
    }
  });
  assert_blocked(
    &second,
    &[backend_pid(&mut first).await],
    "the second half of a share loop",
  )
  .await;
  first.commit().await.unwrap();
  loop_refused(
    second.await.unwrap().expect_err("the share's loop half"),
    "chain-split",
  );
  let shares: i64 = sqlx::query_scalar(
    "SELECT COUNT(*) FROM encryption_key_parts WHERE split_key = $1",
  )
  .bind(id_uuid(&split.id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(shares, 0, "the share did not land");

  // Front of each chain first: K3 (nothing loads through it), P3,
  // then K4 under it; X, P5, then S.
  purge_key(&k3.id).await;
  kp::delete_provider(p3.id.0.clone()).await.unwrap();
  kp::delete_provider(p3.id.0).await.unwrap();
  purge_key(&k4.id).await;
  kp::delete_provider(p4.id.0.clone()).await.unwrap();
  kp::delete_provider(p4.id.0).await.unwrap();
  purge_key(&x.id).await;
  kp::delete_provider(p5.id.0.clone()).await.unwrap();
  kp::delete_provider(p5.id.0).await.unwrap();
  purge_key(&split.id).await;

  // Cleanup, front of the chain first (the RESTRICT references
  // hold each purge until what points at it is gone).
  kp::delete_provider(okms.id.0.clone()).await.unwrap();
  kp::delete_provider(okms.id.0).await.unwrap();
  purge_key(&database.id).await;
  purge_key(&k2.id).await;
  kp::delete_provider(p2.id.0.clone()).await.unwrap();
  kp::delete_provider(p2.id.0).await.unwrap();
  purge_key(&k1.id).await;
  kp::delete_provider(p1.id.0.clone()).await.unwrap();
  kp::delete_provider(p1.id.0).await.unwrap();
  purge_key(&root.id).await;
  for key in [&database, &k2, &k1, &root] {
    encryption_keys().remove(&key.id.0);
  }
}

/// `self_loading` on the key entity (`encryption_key_self_loading`
/// in the schema), what the UI's Memory warnings key off: true for
/// Disk / Database keys and an External key on a provider with
/// credential files, false for a Memory key, an External key whose
/// provider chain ends at a Memory key (directly or through another
/// External key), and an archived key. Every response carrying the
/// entity fills it in, the redacted ones (non-admin readers)
/// included. Purges its own fixtures.
pub(super) async fn self_loading_suite() {
  use cicada_client::{
    api::{
      read::{
        GetEncryptionKey, ListArchivedEncryptionKeys,
        ListEncryptionKeys,
      },
      write::RestoreEncryptionKey,
    },
    entities::{
      encryption_key::{
        EncryptionKeyEntity, EncryptionKeyKind, EncryptionKeyRecord,
      },
      provider::{ProviderKind, ProviderRecord},
    },
  };
  use mogh_resolver::Resolve as _;

  use crate::db::query::{encryption_key as ek, provider as kp};
  use crate::db::sql::{id_uuid, new_id};

  /// A Vault provider: its credential under `bootstrap`, or read
  /// from a file on the Core host when None.
  async fn provider(
    name: &str,
    bootstrap: Option<&EncryptionKeyRecord>,
  ) -> ProviderRecord {
    kp::create_provider(kp::CreateProviderQuery {
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from(name),
      kind: ProviderKind::Vault,
      endpoint: String::from("http://127.0.0.1:8200"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: bootstrap
        .is_none()
        .then(|| String::from("/var/lib/cicada/vault-token")),
      certificate_path: None,
      certificate_key_path: None,
      encryption_key: bootstrap.map(|key| id_uuid(&key.id).unwrap()),
      credential: bootstrap.map(|_| encrypted_data(name)),
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    })
    .await
    .unwrap()
  }

  async fn external_key(
    name: &str,
    provider: &ProviderRecord,
  ) -> EncryptionKeyRecord {
    ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
      kind: EncryptionKeyKind::External,
      path: None,
      key: Some(format!("secret/cicada/{name}")),
      provider: Some(id_uuid(&provider.id).unwrap()),
      ..disk_key_query(name)
    })
    .await
    .unwrap()
  }

  let disk = disk_key("selfload-disk").await;
  let database =
    ek::create_encryption_key(ek::CreateEncryptionKeyQuery {
      kind: EncryptionKeyKind::Database,
      path: None,
      key: Some(String::from("placeholder")),
      ..disk_key_query("selfload-database")
    })
    .await
    .unwrap();
  let memory = seeded_memory_key("selfload-memory", 71).await;
  let files = provider("selfload-files", None).await;
  let on_files = external_key("selfload-on-files", &files).await;
  let on_memory_provider =
    provider("selfload-memory-provider", Some(&memory)).await;
  let on_memory =
    external_key("selfload-on-memory", &on_memory_provider).await;
  // Two hops: the chain still ends at the Memory key.
  let chained_provider =
    provider("selfload-chained-provider", Some(&on_memory)).await;
  let chained =
    external_key("selfload-chained", &chained_provider).await;
  // Two hops ending at a Disk key.
  let on_disk_provider =
    provider("selfload-disk-provider", Some(&disk)).await;
  let on_disk =
    external_key("selfload-on-disk", &on_disk_provider).await;

  let expected = [
    (&disk, true),
    (&database, true),
    (&memory, false),
    (&on_files, true),
    (&on_memory, false),
    (&chained, false),
    (&on_disk, true),
  ];

  fn check(
    keys: &[EncryptionKeyEntity],
    expected: &[(&EncryptionKeyRecord, bool)],
    reader: &str,
  ) {
    for (key, self_loading) in expected {
      let entity = keys
        .iter()
        .find(|entity| entity.id.0 == key.id.0)
        .unwrap_or_else(|| {
          panic!("{reader}: '{}' not listed", key.name)
        });
      assert_eq!(
        entity.self_loading, *self_loading,
        "{reader}: '{}'",
        key.name
      );
    }
  }

  // The helpers: one key, and a listing (one query).
  for (key, self_loading) in expected {
    let entity =
      crate::encryption::encryption_key_entity(key.clone())
        .await
        .unwrap();
    assert_eq!(entity.self_loading, self_loading, "{}", key.name);
  }
  let entities = crate::encryption::encryption_key_entities(
    expected.iter().map(|(key, _)| (*key).clone()).collect(),
  )
  .await
  .unwrap();
  check(&entities, &expected, "encryption_key_entities");
  // No query for nothing.
  assert!(
    crate::encryption::encryption_key_entities(Vec::new())
      .await
      .unwrap()
      .is_empty()
  );

  // The read api, for an admin and redacted for a plain user: it is
  // not secret, the UI warns every reader of a key which is not.
  let admin_client =
    user_client("selfload-admin", true, Vec::new()).await;
  let admin = read_args(admin_client.clone());
  // A plain user lists keys through a policy (the base role lists
  // none): the listing is redacted for it all the same.
  query::policy::create_policy(cicada_client::api::write::CreatePolicy {
    name: String::from("selfload-readers"),
    enabled: true,
    groups: Some(vec![String::from("selfload-readers")]),
    roles: None,
    capabilities: Some(vec![
      cicada_client::entities::capability::Capability::EncryptionKeyList,
    ]),
    environments: None,
    filesystems: None,
    encryption_keys: Some(vec![String::from(
      cicada_client::entities::policy::SCOPE_ALL,
    )]),
    providers: None,
    managed_groups: None,
  })
  .await
  .unwrap();
  let user = read_args(
    user_client(
      "selfload-user",
      false,
      vec![String::from("selfload-readers")],
    )
    .await,
  );
  for (args, reader) in [(&admin, "admin"), (&user, "user")] {
    let listed = ListEncryptionKeys {
      terms: vec![String::from("selfload-")],
      provider: None,
      limit: Some(0),
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }
    .resolve(args)
    .await
    .unwrap();
    assert_eq!(listed.len(), expected.len(), "{reader}");
    check(&listed, &expected, reader);
    for (key, self_loading) in expected {
      let got = GetEncryptionKey { id: key.id.clone() }
        .resolve(args)
        .await
        .unwrap();
      assert_eq!(
        got.self_loading, self_loading,
        "{reader}: {}",
        key.name
      );
    }
  }
  // The redacted listing keeps it (and redacts the config).
  let redacted = GetEncryptionKey {
    id: disk.id.clone(),
  }
  .resolve(&user)
  .await
  .unwrap();
  assert!(redacted.self_loading && redacted.path.is_none());

  // Archived keys never load, nor does a key whose chain runs
  // through one (archiving at the query layer, below the handlers'
  // in-use check); restored, the Disk key does again.
  ek::delete_encryption_key(disk.id.0.clone()).await.unwrap();
  let got = crate::encryption::encryption_key_entity(
    ek::get_encryption_key(&on_disk.id.0).await.unwrap(),
  )
  .await
  .unwrap();
  assert!(!got.self_loading, "a chain through an archived key");
  let archived = ListArchivedEncryptionKeys {
    terms: vec![String::from("selfload-disk")],
    provider: None,
    limit: Some(0),
    page: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(archived.len(), 1);
  assert!(!archived[0].self_loading);
  let restored = RestoreEncryptionKey {
    id: disk.id.clone(),
  }
  .resolve(&write_args(admin_client))
  .await
  .unwrap();
  assert!(restored.self_loading);

  purge_key(&on_disk.id).await;
  kp::delete_provider(on_disk_provider.id.0.clone())
    .await
    .unwrap();
  kp::delete_provider(on_disk_provider.id.0).await.unwrap();
  purge_key(&chained.id).await;
  kp::delete_provider(chained_provider.id.0.clone())
    .await
    .unwrap();
  kp::delete_provider(chained_provider.id.0).await.unwrap();
  purge_key(&on_memory.id).await;
  kp::delete_provider(on_memory_provider.id.0.clone())
    .await
    .unwrap();
  kp::delete_provider(on_memory_provider.id.0).await.unwrap();
  purge_key(&on_files.id).await;
  kp::delete_provider(files.id.0.clone()).await.unwrap();
  kp::delete_provider(files.id.0).await.unwrap();
  purge_key(&memory.id).await;
  purge_key(&database.id).await;
  purge_key(&disk.id).await;
}

/// TestProvider reaches a remote Cicada Core even right after
/// the remote refused the provider's credential, like every other
/// Cicada Test action: the remote side may have been fixed since,
/// and the backoff would otherwise fail the Test locally.
pub(super) async fn key_provider_test_backoff_suite() {
  use cicada_client::{
    api::write::TestProvider, entities::provider::ProviderKind,
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  use super::cicada_mock::{MOCK_API_KEY, MOCK_API_SECRET, MockCore};
  use crate::db::query::provider as kp;

  let admin =
    write_args(user_client("kptb-admin", true, Vec::new()).await);
  let mock = MockCore::start().await;
  let token = std::env::temp_dir().join(format!(
    "cicada-test-{}-kptb-secret",
    crate::db::sql::new_id()
  ));
  std::fs::write(&token, MOCK_API_SECRET).unwrap();
  let provider = kp::create_provider(kp::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: crate::db::sql::new_id(),
    name: String::from("kptb-cicada"),
    kind: ProviderKind::Cicada,
    endpoint: mock.endpoint(),
    auth_endpoint: None,
    kms_id: None,
    credential_id: Some(String::from(MOCK_API_KEY)),
    token_path: Some(token.to_string_lossy().to_string()),
    certificate_path: None,
    certificate_key_path: None,
    encryption_key: None,
    credential: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  let test = || TestProvider {
    id: provider.id.clone(),
  };

  // The remote refuses the api key once (a disabled key, say)...
  mock.script_error(
    "/write/CreateApiToken",
    StatusCode::UNAUTHORIZED,
    "Invalid api key",
  );
  let refused = test().resolve(&admin).await.expect_err("refused");
  let message = format!("{:#}", refused.error);
  assert!(message.contains("refused the api key"), "{message}");
  // ...and is fixed: the next Test reaches it and passes.
  test().resolve(&admin).await.unwrap();
  assert_eq!(mock.seen_at("/write/CreateApiToken").len(), 2);

  for _ in 0..2 {
    kp::delete_provider(provider.id.0.clone()).await.unwrap();
  }
  std::fs::remove_file(token).unwrap();
}
