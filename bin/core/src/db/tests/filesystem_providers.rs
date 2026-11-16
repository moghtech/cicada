use super::*;
use cicada_client::entities::provider::ProviderResource;

/// Filesystem providers at the query layer: claims hydrate onto
/// records, exclusivity is a database constraint with friendly
/// conflict errors, claim replacement keeps / resets sync status
/// by whether the mapping changed, archive keeps claims while
/// purge releases them (clearing the synced markers), and the
/// poll query respects intervals.
pub(super) async fn filesystem_providers_suite() {
  use cicada_client::{
    api::write::UpdateFilesystem,
    entities::{
      filesystem::FilesystemId,
      node::NodeKind,
      provider::{ProviderId, ProviderKind},
    },
  };

  use crate::db::query::filesystem::SourceChange;
  use crate::db::query::filesystem_source as fs_source;
  use crate::db::query::provider as fp;
  use crate::db::sql::new_id;

  let fs_a = filesystem("fp-a").await;
  let fs_b = filesystem("fp-b").await;

  let source = |filesystem: &FilesystemId,
                provider: &ProviderId,
                repo: &str,
                subpath: &str,
                git_ref: Option<&str>| {
    fs_source::Source {
      environments: Vec::new(),
      filesystem: filesystem.clone(),
      provider: provider.clone(),
      repo: repo.to_string(),
      git_ref: git_ref.map(String::from),
      subpath: subpath.to_string(),
      synced_commit: None,
    }
  };
  let empty_update = |filesystem: &FilesystemId| UpdateFilesystem {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    source_environments: None,
    id: filesystem.clone(),
    name: None,
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
    clear_source: None,
  };
  let set_source = |source: fs_source::Source| async move {
    query::filesystem::update_filesystem(
      &empty_update(&source.filesystem),
      SourceChange::Set(source),
    )
    .await
  };

  // The provider is just the host: endpoint + credential.
  let provider = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("host"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://example.com"),
    poll_interval_secs: 300,
    token_path: None,
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  assert!(
    fp::list_all_providers(
      &[],
      Page::ALL,
      Default::default(),
      fp::ProviderFilter {
        serves: Some(ProviderResource::Filesystems),
        ..Default::default()
      },
      None,
    )
    .await
    .unwrap()
    .iter()
    .any(|p| p.id == provider.id)
  );

  // Filesystems name their repository themselves: two sources on
  // the same provider, different repos.
  let fs_a_record = set_source(source(
    &fs_a.id,
    &provider.id,
    "org/configs",
    "apps/a",
    None,
  ))
  .await
  .unwrap();
  assert_eq!(fs_a_record.provider.as_ref().unwrap().0, provider.id.0);
  assert_eq!(fs_a_record.repo.as_deref(), Some("org/configs"));
  // The derived link joins the provider endpoint with the repo.
  assert_eq!(
    fs_a_record.link.as_deref(),
    Some("https://example.com/org/configs")
  );
  assert_eq!(fs_a_record.subpath, "apps/a");
  set_source(source(
    &fs_b.id,
    &provider.id,
    "org/other",
    "",
    Some("dev"),
  ))
  .await
  .unwrap();

  // The source is visible from the guard query, and the provider
  // lists both sources.
  let (holder, holder_name, holder_archived) =
    fs_source::source_provider(&fs_a.id).await.unwrap().unwrap();
  assert_eq!(holder.0, provider.id.0);
  assert_eq!(holder_name, "host");
  assert!(!holder_archived);
  let sources = fs_source::list_provider_sources(&provider.id)
    .await
    .unwrap();
  assert_eq!(sources.len(), 2);
  assert_eq!(sources[0].repo, "org/configs");
  assert_eq!(sources[1].repo, "org/other");

  // An archived filesystem keeps its source but leaves the
  // provider's sync list until restored.
  query::filesystem::delete_filesystem(fs_b.id.clone())
    .await
    .unwrap();
  assert!(fs_source::get_source(&fs_b.id).await.unwrap().is_some());
  let sources = fs_source::list_provider_sources(&provider.id)
    .await
    .unwrap();
  assert_eq!(sources.len(), 1);
  assert_eq!(sources[0].filesystem.0, fs_a.id.0);
  query::filesystem::restore_filesystem(fs_b.id.clone())
    .await
    .unwrap();
  assert_eq!(
    fs_source::list_provider_sources(&provider.id)
      .await
      .unwrap()
      .len(),
    2
  );

  // Sync status round trips: provider last_sync, per-source
  // commit / error.
  fp::mark_synced(&provider.id).await.unwrap();
  fs_source::update_source_status(
    &source(&fs_a.id, &provider.id, "org/configs", "apps/a", None),
    Ok("commit-1"),
  )
  .await
  .unwrap();
  fs_source::update_source_status(
    &source(&fs_b.id, &provider.id, "org/other", "", Some("dev")),
    Err("boom"),
  )
  .await
  .unwrap();
  // A stamp for a mapping the row no longer (or never) matched
  // silently misses: a stale sync must not mark a replaced
  // source as synced.
  fs_source::update_source_status(
    &source(&fs_a.id, &provider.id, "org/stale", "apps/a", None),
    Ok("stale-commit"),
  )
  .await
  .unwrap();
  assert!(
    fp::get_provider(&provider.id.0)
      .await
      .unwrap()
      .last_sync
      .is_some()
  );
  let a_record = query::filesystem::get_filesystem(fs_a.id.0.clone())
    .await
    .unwrap();
  assert_eq!(a_record.synced_commit.as_deref(), Some("commit-1"));
  assert!(a_record.last_sync.is_some());
  assert!(a_record.last_error.is_none());
  let b_record = query::filesystem::get_filesystem(fs_b.id.0.clone())
    .await
    .unwrap();
  assert_eq!(b_record.last_error.as_deref(), Some("boom"));

  // An unchanged mapping keeps the sync status; a changed one
  // resets it (including a stale error).
  let kept = set_source(source(
    &fs_a.id,
    &provider.id,
    "org/configs",
    "apps/a",
    None,
  ))
  .await
  .unwrap();
  assert_eq!(kept.synced_commit.as_deref(), Some("commit-1"));
  let changed = set_source(source(
    &fs_b.id,
    &provider.id,
    "org/other",
    "apps/b2",
    Some("dev"),
  ))
  .await
  .unwrap();
  assert_eq!(changed.subpath, "apps/b2");
  assert!(changed.synced_commit.is_none());
  assert!(changed.last_error.is_none());

  // Moving a source onto another provider resets its status too,
  // and the old provider no longer lists it.
  let provider2 = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("host2"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://example.org"),
    poll_interval_secs: 300,
    token_path: None,
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  fs_source::update_source_status(
    &source(
      &fs_b.id,
      &provider.id,
      "org/other",
      "apps/b2",
      Some("dev"),
    ),
    Ok("commit-2"),
  )
  .await
  .unwrap();
  let moved = set_source(source(
    &fs_b.id,
    &provider2.id,
    "org/other",
    "apps/b2",
    Some("dev"),
  ))
  .await
  .unwrap();
  assert!(moved.synced_commit.is_none());
  assert_eq!(
    fs_source::list_provider_sources(&provider.id)
      .await
      .unwrap()
      .len(),
    1
  );
  // Move it back for the archive / purge flow below.
  set_source(source(
    &fs_b.id,
    &provider.id,
    "org/other",
    "apps/b2",
    Some("dev"),
  ))
  .await
  .unwrap();
  fp::delete_provider(provider2.id.0.clone()).await.unwrap();
  fp::delete_provider(provider2.id.0.clone()).await.unwrap();

  // Poll query: interval 0 is never due; 300 with a stale sync
  // is. (provider2 is gone; only `provider` can be due.)
  fp::update_provider(
    UpdateProvider {
      auth_endpoint: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      credential: None,
      certificate: None,
      certificate_key: None,
      encryption_key: None,
      certificate_path: None,
      certificate_key_path: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      clear_credential: None,
      cache_ttl_secs: None,
      credential_id: None,
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      poll_interval_secs: Some(0),
      token_path: None,
      jwt_path: None,
    },
    fp::UpdateCredential::Keep,
    fp::ClearFields {
      credential_id: false,
      jwt_path: false,
      ..Default::default()
    },
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .unwrap();
  let due = fp::list_providers_to_sync().await.unwrap();
  assert!(
    due.is_empty(),
    "{:?}",
    due.iter().map(|p| p.name.as_str()).collect::<Vec<_>>()
  );
  fp::update_provider(
    UpdateProvider {
      auth_endpoint: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      credential: None,
      certificate: None,
      certificate_key: None,
      encryption_key: None,
      certificate_path: None,
      certificate_key_path: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      clear_credential: None,
      cache_ttl_secs: None,
      credential_id: None,
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      poll_interval_secs: Some(300),
      token_path: None,
      jwt_path: None,
    },
    fp::UpdateCredential::Keep,
    fp::ClearFields {
      credential_id: false,
      jwt_path: false,
      ..Default::default()
    },
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .unwrap();
  // last_sync was just now: not due yet.
  assert!(fp::list_providers_to_sync().await.unwrap().is_empty());
  sqlx::query(
    "UPDATE providers \
    SET last_sync = now() - interval '1 hour' WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&provider.id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  assert!(
    fp::list_providers_to_sync()
      .await
      .unwrap()
      .iter()
      .any(|p| p.id == provider.id)
  );

  // Inline credential storage, sharing the secret provider shape.
  let key_id = {
    let key = query::encryption_key::create_encryption_key(
      query::encryption_key::CreateEncryptionKeyQuery {
        kms: false,
        name: String::from("fp-cred-key"),
        kind:
          cicada_client::entities::encryption_key::EncryptionKeyKind::Database,
        key: Some(String::from("k")),
        path: None,
        provider: None,
        key_id: None,
        verification: String::from("v"),
        verification_encrypted: String::from("ve"),
        verification_nonce: String::from("vn"),
        cipher: Default::default(),
        default: false,
        app: false,
      },
    )
    .await
    .unwrap();
    key.id
  };
  fp::update_provider(
    UpdateProvider {
      auth_endpoint: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      credential: None,
      certificate: None,
      certificate_key: None,
      encryption_key: None,
      certificate_path: None,
      certificate_key_path: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      clear_credential: None,
      cache_ttl_secs: None,
      credential_id: None,
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      poll_interval_secs: None,
      token_path: None,
      jwt_path: None,
    },
    fp::UpdateCredential::Inline(
      key_id.clone(),
      encrypted_data("fp"),
      None,
    ),
    fp::ClearFields {
      credential_id: false,
      jwt_path: false,
      ..Default::default()
    },
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .unwrap();
  let stored = fp::get_provider_credential(&provider.id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored.data, encrypted_data("fp").data);
  assert!(
    query::encryption_key::encryption_key_in_use(
      crate::db::pool(),
      &key_id
    )
    .await
    .unwrap()
  );
  // Clear drops the credential (public repositories).
  fp::update_provider(
    UpdateProvider {
      auth_endpoint: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      credential: None,
      certificate: None,
      certificate_key: None,
      encryption_key: None,
      certificate_path: None,
      certificate_key_path: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      clear_credential: None,
      cache_ttl_secs: None,
      credential_id: None,
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      poll_interval_secs: None,
      token_path: None,
      jwt_path: None,
    },
    fp::UpdateCredential::Clear,
    fp::ClearFields {
      credential_id: false,
      jwt_path: false,
      ..Default::default()
    },
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
  .unwrap();
  assert!(
    fp::get_provider_credential(&provider.id)
      .await
      .unwrap()
      .is_none()
  );

  // A node with a synced marker, to verify releases clear it.
  let node = query::node::create_node(
    crate::db::query::node::CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs_a.id.clone(),
      parent: 1,
      name: String::from("synced.txt"),
      kind: NodeKind::File,
      perm: None,
      checkpointing: None,
      interpolation: None,
    },
  )
  .await
  .unwrap();
  // A sync writes under the filesystem's key, pinning a keyless
  // filesystem first (sync_write_key).
  query::filesystem::pin_encryption_key(&fs_a.id, &key_id)
    .await
    .unwrap();
  query::node::update_node_from_sync(
    &fs_a.id,
    node.id.clone(),
    key_id.clone(),
    encrypted_data("blob"),
    4,
    "oid-1",
  )
  .await
  .unwrap();

  // A folder beside it, which never holds a marker.
  let folder = query::node::create_node(
    crate::db::query::node::CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs_a.id.clone(),
      parent: 1,
      name: String::from("synced-dir"),
      kind: NodeKind::Folder,
      perm: None,
      checkpointing: None,
      interpolation: None,
    },
  )
  .await
  .unwrap();
  let synced_stamp =
    query::node::get_node(&node.id.0).await.unwrap().updated_at;

  // Clearing the source releases the filesystem: it is
  // hand-managed again, and its synced markers are cleared so a
  // later re-source must not trust the stale oids. No contents
  // change: the files keep their updated_at (the devices' content
  // cache key), and rows without a marker are not even written.
  let released = query::filesystem::update_filesystem(
    &empty_update(&fs_a.id),
    SourceChange::Clear,
  )
  .await
  .unwrap();
  assert!(released.provider.is_none());
  assert!(
    fs_source::source_provider(&fs_a.id)
      .await
      .unwrap()
      .is_none()
  );
  let released = query::node::get_node(&node.id.0).await.unwrap();
  assert!(released.synced_oid.is_none());
  assert_eq!(released.updated_at, synced_stamp);
  assert_eq!(
    query::node::get_node(&folder.id.0)
      .await
      .unwrap()
      .updated_at,
    folder.updated_at
  );

  // Re-source and re-mark for the archive / purge flow below.
  set_source(source(
    &fs_a.id,
    &provider.id,
    "org/configs",
    "apps/a",
    None,
  ))
  .await
  .unwrap();
  query::node::update_node_from_sync(
    &fs_a.id,
    node.id.clone(),
    key_id.clone(),
    encrypted_data("blob"),
    4,
    "oid-1",
  )
  .await
  .unwrap();

  let remarked_stamp =
    query::node::get_node(&node.id.0).await.unwrap().updated_at;

  // Archiving the provider keeps the sources (the guard still
  // names the archived holder).
  let archived =
    fp::delete_provider(provider.id.0.clone()).await.unwrap();
  assert!(archived.archived.is_some());
  let (_, _, holder_archived) =
    fs_source::source_provider(&fs_a.id).await.unwrap().unwrap();
  assert!(holder_archived);
  assert_eq!(
    fs_source::list_provider_sources(&provider.id)
      .await
      .unwrap()
      .len(),
    2
  );
  assert_eq!(
    fp::list_archived_providers(&[], Page::ALL, None)
      .await
      .unwrap()
      .len(),
    1
  );

  // Restore resumes with the sources intact.
  let restored =
    fp::restore_provider(provider.id.clone()).await.unwrap();
  assert!(restored.archived.is_none());
  assert_eq!(
    fs_source::list_provider_sources(&provider.id)
      .await
      .unwrap()
      .len(),
    2
  );

  // Purge releases the sources and clears the synced markers.
  fp::delete_provider(provider.id.0.clone()).await.unwrap();
  fp::delete_provider(provider.id.0.clone()).await.unwrap();
  assert!(
    fs_source::source_provider(&fs_a.id)
      .await
      .unwrap()
      .is_none()
  );
  assert!(
    query::filesystem::get_filesystem(fs_a.id.0.clone())
      .await
      .unwrap()
      .provider
      .is_none()
  );
  let node = query::node::get_node(&node.id.0).await.unwrap();
  assert!(node.synced_oid.is_none());
  assert_eq!(node.updated_at, remarked_stamp);
  assert_eq!(
    query::node::get_node(&folder.id.0)
      .await
      .unwrap()
      .updated_at,
    folder.updated_at
  );

  // A credential move is compare-and-swap on the envelope it read
  // (like every other envelope move): an UpdateProvider
  // that stored a fresh token in between is never silently
  // reverted to the old one.
  let cas = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("host-cas"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://example.com"),
    poll_interval_secs: 300,
    token_path: None,
    encryption_key: Some(crate::db::sql::id_uuid(&key_id).unwrap()),
    credential: Some(encrypted_data("fp-cas")),
    jwt_path: None,
  })
  .await
  .unwrap();
  let read =
    fp::get_provider_credential(&cas.id).await.unwrap().unwrap();
  // The concurrent credential update lands after the move read
  // the envelope it means to rewrap.
  assert!(
    fp::update_provider_credential_if(
      &cas.id,
      &key_id,
      encrypted_data("fp-cas-new"),
      &read.key,
    )
    .await
    .unwrap()
  );
  let refused = crate::encryption::store_moved_credential(
    &cas,
    &key_id,
    encrypted_data("fp-cas-moved"),
    &read.key,
  )
  .await
  .expect_err("a move from a stale read must not land");
  assert_eq!(refused.status, axum::http::StatusCode::CONFLICT);
  let current =
    fp::get_provider_credential(&cas.id).await.unwrap().unwrap();
  assert_eq!(
    current.data,
    encrypted_data("fp-cas-new").data,
    "the concurrent credential survives the refused move"
  );
  // Guarded on the envelope the row actually holds, it lands.
  crate::encryption::store_moved_credential(
    &cas,
    &key_id,
    encrypted_data("fp-cas-moved"),
    &current.key,
  )
  .await
  .unwrap();
  assert_eq!(
    fp::get_provider_credential(&cas.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    encrypted_data("fp-cas-moved").data
  );

  // Endpoints never carry URL userinfo: the GitHub / GitLab
  // `https://<token>@github.com` shortcut would publish the token
  // as the filesystem's `link` (and in connection errors). 400 at
  // create and at update, alongside the cleartext-http refusal.
  use cicada_client::api::write::{CreateProvider, UpdateProvider};
  use mogh_resolver::Resolve as _;
  let args = write_args(admin_client("fp-endpoint-admin").await);
  let refused = CreateProvider {
    kms_id: None,
    auth_endpoint: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    cache_ttl_secs: None,
    credential_id: None,
    name: String::from("host-userinfo"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://ghp_token@github.com"),
    poll_interval_secs: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    jwt_path: None,
  }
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
  let refused = UpdateProvider {
    auth_endpoint: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    cache_ttl_secs: None,
    credential_id: None,
    id: cas.id.clone(),
    name: None,
    endpoint: Some(String::from("https://user:password@example.com")),
    poll_interval_secs: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    clear_credential: None,
    jwt_path: None,
  }
  .resolve(&args)
  .await
  .expect_err("userinfo endpoints are refused");
  assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  assert_eq!(
    fp::get_provider(&cas.id.0).await.unwrap().endpoint,
    "https://example.com",
    "the refused update leaves the endpoint alone"
  );
  fp::delete_provider(cas.id.0.clone()).await.unwrap();

  // A credential is trimmed like every other provider kind's: a
  // whitespace-only one is no credential at all, never stored.
  let blank = CreateProvider {
    kms_id: None,
    auth_endpoint: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    cache_ttl_secs: None,
    credential_id: None,
    name: String::from("host-blank-credential"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://example.com"),
    poll_interval_secs: None,
    credential: Some(String::from("  \n")),
    encryption_key: None,
    token_path: None,
    jwt_path: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  assert!(!blank.credential_set);
  for _ in 0..2 {
    fp::delete_provider(blank.id.0.clone()).await.unwrap();
  }

  // Cicada providers (another Cicada Core) are reached over
  // http(s) (never a local path or file://, not even from an
  // admin), always hold a credential, and take a
  // `credential_id` (the remote api key; git carries none). A
  // config that cannot work is refused before anything reaches the
  // remote (400, nothing created).
  let signing =
    mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Signature)
      .unwrap();
  let cicada = |endpoint: &str| CreateProvider {
    kms_id: None,
    auth_endpoint: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    cache_ttl_secs: None,
    credential_id: None,
    name: String::from("fp-cicada-refused"),
    kind: ProviderKind::Cicada,
    endpoint: String::from(endpoint),
    poll_interval_secs: None,
    credential: Some(signing.private.as_str().to_string()),
    encryption_key: Some(key_id.clone()),
    token_path: None,
    jwt_path: None,
  };
  let providers = fp::count_providers(None).await.unwrap();
  for (request, expected) in [
    // http passes the rules (like for Cicada secret providers):
    // the verification then fails at the connection.
    (cicada("http://127.0.0.1:1"), "Provider verification failed"),
    (cicada("file:///srv/cicada"), "never a local path"),
    (cicada("/srv/cicada"), "must be the remote Core's address"),
    (
      cicada("https://user:password@cicada.example.com"),
      "must not carry credentials",
    ),
    (
      cicada("https://cicada.example.com/#f"),
      "must not carry a query or a fragment",
    ),
    (
      CreateProvider {
        credential: None,
        encryption_key: None,
        ..cicada("https://cicada.example.com")
      },
      "require a credential",
    ),
    (
      CreateProvider {
        credential_id: Some(String::from("role-id")),
        ..cicada("https://cicada.example.com")
      },
      "must be the remote api key (K_…_K)",
    ),
    (
      CreateProvider {
        credential: Some(String::from("S_fp_cicada_secret_S")),
        ..cicada("https://cicada.example.com")
      },
      "looks like an api key",
    ),
    (
      CreateProvider {
        credential_id: Some(String::from("K_fp_cicada_K")),
        credential: Some(String::from("K_fp_cicada_K:S_fp_cicada_S")),
        ..cicada("https://cicada.example.com")
      },
      "goes in 'credential_id'",
    ),
    (
      CreateProvider {
        kind: ProviderKind::Git,
        credential_id: Some(String::from("K_fp_git_K")),
        credential: None,
        ..cicada("https://git.example.com")
      },
      "'credential_id' does not apply to Git providers",
    ),
  ] {
    let credential = request.credential.clone();
    let refused = request
      .resolve(&args)
      .await
      .expect_err("the Cicada config is refused");
    let message = format!("{:#}", refused.error);
    assert_eq!(
      refused.status,
      axum::http::StatusCode::BAD_REQUEST,
      "{message}"
    );
    assert!(message.contains(expected), "{expected}: {message}");
    if let Some(credential) = credential {
      assert!(
        !message.contains(&credential),
        "the credential is echoed: {message}"
      );
    }
  }
  assert_eq!(fp::count_providers(None).await.unwrap(), providers);

  // An update syncs the sourced filesystems inline only when it
  // changes how the repositories are reached (compared against the
  // stored record), not on a rename or on the current values sent
  // again. A provider without sources still stamps `last_sync`
  // when it syncs, which is what this watches.
  let resync = CreateProvider {
    kms_id: None,
    auth_endpoint: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    cache_ttl_secs: None,
    credential_id: None,
    name: String::from("fp-resync"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://resync.example.com"),
    poll_interval_secs: None,
    credential: None,
    encryption_key: None,
    token_path: Some(String::from("/var/lib/cicada/resync-token")),
    jwt_path: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  assert!(resync.last_sync.is_none());
  let update = |name: Option<&str>,
                endpoint: Option<&str>,
                token_path: Option<&str>,
                clear_credential: Option<bool>| {
    UpdateProvider {
      auth_endpoint: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      cache_ttl_secs: None,
      credential_id: None,
      id: resync.id.clone(),
      name: name.map(String::from),
      endpoint: endpoint.map(String::from),
      poll_interval_secs: None,
      credential: None,
      encryption_key: None,
      token_path: token_path.map(String::from),
      clear_credential,
      jwt_path: None,
    }
  };
  let last_sync =
    async || fp::get_provider(&resync.id.0).await.unwrap().last_sync;
  // A rename resending the current endpoint (normalized the same
  // way, trailing `/` and all) and token file syncs nothing.
  let renamed = update(
    Some("fp-resync-renamed"),
    Some("https://resync.example.com/"),
    Some("/var/lib/cicada/resync-token"),
    None,
  )
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(renamed.name, "fp-resync-renamed");
  assert!(last_sync().await.is_none(), "a rename does not sync");
  // A new endpoint does (with the token file re-sent: the endpoint
  // re-entry rule).
  update(
    None,
    Some("https://resync-2.example.com"),
    Some("/var/lib/cicada/resync-token"),
    None,
  )
  .resolve(&args)
  .await
  .unwrap();
  let after_endpoint = last_sync().await;
  assert!(after_endpoint.is_some(), "a new endpoint syncs");
  // So does a new token file...
  update(None, None, Some("/var/lib/cicada/resync-token-2"), None)
    .resolve(&args)
    .await
    .unwrap();
  let after_token = last_sync().await;
  assert!(after_token > after_endpoint, "a new token file syncs");
  // ...but not the same one again.
  update(None, None, Some("/var/lib/cicada/resync-token-2"), None)
    .resolve(&args)
    .await
    .unwrap();
  assert_eq!(last_sync().await, after_token);
  // Dropping the credential syncs once; with none left, clearing
  // again changes nothing.
  update(None, None, None, Some(true))
    .resolve(&args)
    .await
    .unwrap();
  let after_clear = last_sync().await;
  assert!(after_clear > after_token, "dropping the token file syncs");
  update(None, None, None, Some(true))
    .resolve(&args)
    .await
    .unwrap();
  assert_eq!(last_sync().await, after_clear);
  fp::delete_provider(resync.id.0.clone()).await.unwrap();
  fp::delete_provider(resync.id.0.clone()).await.unwrap();
  fp::delete_provider(cas.id.0.clone()).await.unwrap();

  // Cleanup: the filesystems go first (their nodes pin the key).
  for fs in [fs_a.id, fs_b.id] {
    query::filesystem::delete_filesystem(fs.clone())
      .await
      .unwrap();
    query::filesystem::delete_filesystem(fs).await.unwrap();
  }
  query::encryption_key::delete_encryption_key(key_id.0.clone())
    .await
    .unwrap();
  query::encryption_key::delete_encryption_key(key_id.0)
    .await
    .unwrap();
}

/// Converting a hand-managed filesystem to a provider source
/// archives its local nodes (the reconciler frees anything not in
/// git). Purging those nodes from the archive must stay possible
/// while the filesystem is managed — the not-managed guard only
/// locks the active tree. Restores and first-stage deletes stay
/// blocked: they mutate the synced tree.
pub(super) async fn managed_archive_purge_suite() {
  use cicada_client::{
    api::write::{
      BatchDeleteNodes, CreateNode, DeleteNode, RestoreNode,
    },
    entities::node::{NodeId, NodeKind},
  };
  use mogh_resolver::Resolve as _;

  use crate::db::query::filesystem::SourceChange;
  use crate::db::query::filesystem_source as fs_source;
  use crate::db::query::provider as fp;
  use crate::db::sql::new_id;

  let args = write_args(
    user_client("managed-archive-admin", true, Vec::new()).await,
  );

  let fs = filesystem("managed-archive-fs").await;

  // Local nodes from before the conversion: a folder holding a
  // file, plus two loose files.
  let create = |parent: u64, name: &str, kind: NodeKind| {
    query::node::create_node(query::node::CreateNodeQuery {
      checkpoint_retention: None,
      filesystem: fs.id.clone(),
      parent,
      name: String::from(name),
      kind,
      perm: None,
      checkpointing: None,
      interpolation: None,
    })
  };
  let folder = create(1, "local", NodeKind::Folder).await.unwrap();
  let file = create(folder.inode, "config.txt", NodeKind::File)
    .await
    .unwrap();
  let stray = create(1, "stray.txt", NodeKind::File).await.unwrap();
  let stray2 = create(1, "stray2.txt", NodeKind::File).await.unwrap();

  // The conversion's reconcile archives them (query layer, as the
  // reconciler writes underneath the guard).
  query::node::delete_node(
    NodeId(folder.id.0.clone()),
    &folder.filesystem,
    None,
  )
  .await
  .unwrap();
  query::node::delete_node(
    NodeId(stray.id.0.clone()),
    &stray.filesystem,
    None,
  )
  .await
  .unwrap();
  query::node::delete_node(
    NodeId(stray2.id.0.clone()),
    &stray2.filesystem,
    None,
  )
  .await
  .unwrap();

  // Convert to a provider source: the filesystem is now managed.
  let provider = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("managed-archive-host"),
    kind: cicada_client::entities::provider::ProviderKind::Git,
    endpoint: String::from("https://example.com"),
    poll_interval_secs: 300,
    token_path: None,
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  query::filesystem::update_filesystem(
    &cicada_client::api::write::UpdateFilesystem {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      source_environments: None,
      id: fs.id.clone(),
      name: None,
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
      clear_source: None,
    },
    SourceChange::Set(fs_source::Source {
      environments: Vec::new(),
      filesystem: fs.id.clone(),
      provider: provider.id.clone(),
      repo: String::from("org/managed"),
      git_ref: None,
      subpath: String::new(),
      synced_commit: None,
    }),
  )
  .await
  .unwrap();

  // Active-tree mutations are locked.
  let err = CreateNode {
    checkpoint_retention: None,
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("new-folder"),
    perm: None,
    kind: NodeKind::Folder,
    checkpointing: None,
    interpolation: None,
    data: None,
    checkpoint: None,
    checkpoint_name: None,
    checkpoint_description: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert!(
    format!("{err:?}").contains("sourced from provider"),
    "{err:?}"
  );

  // A restore would push a node back into the synced tree: blocked,
  // single and batch.
  let err = RestoreNode {
    id: NodeId(stray.id.0.clone()),
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert!(
    format!("{err:?}").contains("sourced from provider"),
    "{err:?}"
  );
  let err = cicada_client::api::write::BatchRestoreNodes {
    ids: vec![NodeId(stray.id.0.clone())],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert!(
    format!("{err:?}").contains("sourced from provider"),
    "{err:?}"
  );

  // Purging the archived subtree never touches the synced tree:
  // it must work on the managed filesystem.
  let deleted = DeleteNode {
    id: NodeId(folder.id.0.clone()),
    move_children: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(deleted.len(), 2);
  for id in [&folder.id.0, &file.id.0] {
    assert_eq!(
      query::node::get_node(id).await.unwrap_err().status,
      axum::http::StatusCode::NOT_FOUND
    );
  }

  // Batch purge of archived nodes works the same way.
  let deleted = BatchDeleteNodes {
    ids: vec![
      NodeId(stray.id.0.clone()),
      NodeId(stray2.id.0.clone()),
    ],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(deleted.len(), 2);

  // A first-stage delete (archiving an active node) still counts
  // as a tree mutation: blocked, single and batch.
  let active = create(1, "active.txt", NodeKind::File).await.unwrap();
  let err = DeleteNode {
    id: NodeId(active.id.0.clone()),
    move_children: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert!(
    format!("{err:?}").contains("sourced from provider"),
    "{err:?}"
  );
  let err = BatchDeleteNodes {
    ids: vec![NodeId(active.id.0.clone())],
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert!(
    format!("{err:?}").contains("sourced from provider"),
    "{err:?}"
  );

  // Cleanup: purge the provider (releases the source), then the
  // filesystem.
  fp::delete_provider(provider.id.0.clone()).await.unwrap();
  fp::delete_provider(provider.id.0.clone()).await.unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
}

/// A git sync that fails part-way through its writes must not leave
/// the previous commit's stamp vouching for the partly written tree:
/// a ref moved back to that commit (the natural rollback of a push
/// that broke the sync) would skip the sync as already done and
/// clear the error, keeping the half-applied files.
pub(super) async fn git_partial_sync_suite() {
  use crate::clients::git::{Git, GitRef};
  use crate::db::query::filesystem::SourceChange;
  use crate::db::query::filesystem_source as fs_source;
  use crate::db::query::provider as fp;
  use crate::db::sql::new_id;
  use crate::filesystem_providers::{
    Contents, apply_tree, git::GitContents, prepare,
    reconcile::SyncFile, valid_node_name,
  };

  let git = |dir: &std::path::Path, args: &[&str]| {
    std::process::Command::new("git")
      .args(args)
      .current_dir(dir)
      .env("GIT_AUTHOR_NAME", "t")
      .env("GIT_AUTHOR_EMAIL", "t@t")
      .env("GIT_COMMITTER_NAME", "t")
      .env("GIT_COMMITTER_EMAIL", "t@t")
      .output()
      .is_ok_and(|out| out.status.success())
  };
  let base = std::env::temp_dir()
    .join(format!("cicada-partial-sync-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  let work = base.join("work");
  std::fs::create_dir_all(&work).unwrap();
  if !git(&work, &["init", "-b", "main"]) {
    eprintln!("SKIP git_partial_sync_suite: no `git` CLI");
    return;
  }
  std::fs::write(work.join("a.txt"), "a1").unwrap();
  std::fs::write(work.join("b.txt"), "b1").unwrap();
  assert!(git(&work, &["add", "."]));
  assert!(git(&work, &["commit", "-m", "c1"]));
  let client =
    Git::new(work.to_str().unwrap(), None, base.join("cache"));
  let c1 = client.fetch(vec![GitRef::Head]).await.unwrap()
    [&GitRef::Head]
    .clone();
  let tree = |commit: String| {
    let client = &client;
    async move {
      client
        .tree(commit, String::new(), valid_node_name)
        .await
        .unwrap()
        .into_iter()
        .map(SyncFile::from)
        .collect::<Vec<_>>()
    }
  };

  // A filesystem sourced from the repository.
  let key = seeded_memory_key("partial-sync-key", 121).await;
  let fs = keyed_filesystem("partial-sync-fs", &key.id).await;
  let provider = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("partial-sync-host"),
    kind: cicada_client::entities::provider::ProviderKind::Git,
    endpoint: base.to_str().unwrap().to_string(),
    poll_interval_secs: 300,
    token_path: None,
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  query::filesystem::update_filesystem(
    &cicada_client::api::write::UpdateFilesystem {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      source_environments: None,
      id: fs.id.clone(),
      name: None,
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
      clear_source: None,
    },
    SourceChange::Set(fs_source::Source {
      environments: Vec::new(),
      filesystem: fs.id.clone(),
      provider: provider.id.clone(),
      repo: String::from("work"),
      git_ref: None,
      subpath: String::new(),
      synced_commit: None,
    }),
  )
  .await
  .unwrap();
  let source = || async {
    fs_source::get_source(&fs.id).await.unwrap().unwrap()
  };
  let names = || async {
    let mut names = query::node::list_filesystem_nodes(&fs.id)
      .await
      .unwrap()
      .into_iter()
      .map(|node| node.name)
      .collect::<Vec<_>>();
    names.sort();
    names
  };

  // A complete sync at C1, stamped as the sync loop stamps it.
  let synced = source().await;
  apply_tree(
    &synced,
    prepare(&synced).await.unwrap(),
    tree(c1.clone()).await,
    &mut Contents::Git(GitContents::new(&client, &synced)),
  )
  .await
  .unwrap();
  fs_source::update_source_status(&synced, Ok(&c1))
    .await
    .unwrap();
  assert_eq!(
    source().await.synced_commit.as_deref(),
    Some(c1.as_str())
  );
  assert_eq!(names().await, ["a.txt", "b.txt"]);

  // The next commit's apply fails part-way: c.txt is written, then
  // d.txt's blob cannot be read (git fails the sync on it).
  let mut desired = tree(c1.clone()).await;
  let a = desired.iter().find(|file| file.path == "a.txt").unwrap();
  let mut c = a.clone();
  c.path = String::from("c.txt");
  let mut d = a.clone();
  d.path = String::from("d.txt");
  d.oid = "1".repeat(40);
  d.locator = d.oid.clone();
  desired.extend([c, d]);
  let failing = source().await;
  let error = apply_tree(
    &failing,
    prepare(&failing).await.unwrap(),
    desired,
    &mut Contents::Git(GitContents::new(&client, &failing)),
  )
  .await
  .unwrap_err();
  assert!(
    format!("{:#}", error.error).contains("Blob missing"),
    "{:#}",
    error.error
  );
  assert_eq!(names().await, ["a.txt", "b.txt", "c.txt"]);
  // The stamp no longer vouches for C1: the ref going back to it
  // reconciles the tree again, instead of being skipped.
  let stamp = source().await.synced_commit;
  assert_ne!(stamp.as_deref(), Some(c1.as_str()), "{stamp:?}");
  assert_eq!(stamp, Some("0".repeat(40)));

  // Which it does: back to C1's tree, stamped C1 again.
  let resync = source().await;
  apply_tree(
    &resync,
    prepare(&resync).await.unwrap(),
    tree(c1.clone()).await,
    &mut Contents::Git(GitContents::new(&client, &resync)),
  )
  .await
  .unwrap();
  fs_source::update_source_status(&resync, Ok(&c1))
    .await
    .unwrap();
  assert_eq!(names().await, ["a.txt", "b.txt"]);
  assert_eq!(
    source().await.synced_commit.as_deref(),
    Some(c1.as_str())
  );

  // Purge what the resync archived: the archive suite expects an
  // empty node archive.
  for archived in query::node::list_archived_nodes(
    Some(vec![fs.id.clone()]),
    Vec::new(),
    &[],
    Page::ALL,
  )
  .await
  .unwrap()
  {
    query::node::delete_node(archived.node.id, &fs.id, None)
      .await
      .unwrap();
  }
  let _ = std::fs::remove_dir_all(&base);
}

/// Filesystem provider deletes decide archive vs purge on the rows
/// they lock, under the sync locks of every provider named, each
/// taken once, in id order: two deletes racing on an active
/// provider archive it once and then purge it (its repository
/// cache removed); a batch naming a provider twice, or two batches
/// naming the same providers in opposite orders, never wait on
/// themselves or each other; and a purge racing a restore never
/// releases the sources of a provider that ends up archived.
pub(super) async fn filesystem_provider_delete_races_suite() {
  use std::time::Duration;

  use cicada_client::{
    api::write::{
      BatchDeleteProviders, DeleteProvider, UpdateFilesystem,
    },
    entities::{
      filesystem::FilesystemId,
      provider::{ProviderId, ProviderKind},
    },
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  use crate::db::query::filesystem::SourceChange;
  use crate::db::query::filesystem_source as fs_source;
  use crate::db::query::provider as fp;

  let args =
    write_args(user_client("fpdr-admin", true, Vec::new()).await);
  let provider = |name: &str| {
    fp::create_provider(fp::CreateProviderQuery {
      auth_endpoint: None,
      kms_id: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      certificate_path: None,
      certificate_key_path: None,
      cache_ttl_secs: 120,
      credential_id: None,
      id: crate::db::sql::new_id(),
      name: String::from(name),
      kind: ProviderKind::Git,
      endpoint: String::from("https://example.com"),
      poll_interval_secs: 300,
      token_path: None,
      encryption_key: None,
      credential: None,
      jwt_path: None,
    })
  };
  let set_source = async |filesystem: &FilesystemId,
                          provider: &ProviderId| {
    query::filesystem::update_filesystem(
      &UpdateFilesystem {
        checkpoint_retention: None,
        clear_checkpoint_retention: None,
        source_environments: None,
        id: filesystem.clone(),
        name: None,
        checkpointing: None,
        interpolation: None,
        encryption_key: None,
        provider: None,
        repo: None,
        git_ref: None,
        subpath: None,
        clear_source: None,
      },
      SourceChange::Set(fs_source::Source {
        environments: Vec::new(),
        filesystem: filesystem.clone(),
        provider: provider.clone(),
        repo: String::from("org/races"),
        git_ref: None,
        subpath: String::new(),
        synced_commit: None,
      }),
    )
    .await
    .unwrap();
  };
  let source_of = async |filesystem: &FilesystemId| {
    fs_source::source_provider(filesystem)
      .await
      .unwrap()
      .map(|(provider, _, _)| provider.0)
  };
  let gone = async |provider: &ProviderId| {
    fp::get_provider(&provider.0)
      .await
      .is_err_and(|e| e.status == StatusCode::NOT_FOUND)
  };
  let within = Duration::from_secs(5);

  // ==== two deletes racing on an active provider, beside a sync ====
  // A sync in flight holds the provider's sync lock: neither delete
  // acts until it ends, whatever the other one did meanwhile (the
  // second purges, releasing the sources the sync writes through).
  let raced = provider("fpdr-raced").await.unwrap();
  let fs = filesystem("fpdr-fs").await;
  set_source(&fs.id, &raced.id).await;
  let sync = crate::filesystem_providers::sync_lock(&raced.id.0)
    .lock_owned()
    .await;
  let delete = || {
    let request = DeleteProvider {
      id: raced.id.clone(),
    };
    let args = write_args(args.client.clone());
    tokio::spawn(async move { request.resolve(&args).await })
  };
  let (first, second) = (delete(), delete());
  tokio::time::sleep(Duration::from_millis(300)).await;
  assert!(
    fp::get_provider(&raced.id.0)
      .await
      .is_ok_and(|provider| provider.archived.is_none()),
    "a delete acted beside a sync"
  );
  drop(sync);
  let (first, second) = tokio::time::timeout(within, async {
    (first.await.unwrap(), second.await.unwrap())
  })
  .await
  .expect("racing deletes stalled");
  first.unwrap();
  second.unwrap();
  assert!(gone(&raced.id).await, "the second delete purges");
  assert_eq!(source_of(&fs.id).await, None, "the purge releases");

  // ==== a batch naming a provider twice ====
  let twice = provider("fpdr-twice").await.unwrap();
  fp::delete_provider(twice.id.0.clone()).await.unwrap();
  tokio::time::timeout(
    within,
    BatchDeleteProviders {
      ids: vec![twice.id.clone(), twice.id.clone()],
    }
    .resolve(&args),
  )
  .await
  .expect("the batch waited on its own sync lock")
  .unwrap();
  assert!(gone(&twice.id).await);

  // ==== two batches in opposite orders ====
  let p1 = provider("fpdr-p1").await.unwrap();
  let p2 = provider("fpdr-p2").await.unwrap();
  for p in [&p1, &p2] {
    fp::delete_provider(p.id.0.clone()).await.unwrap();
  }
  let batch = |ids: Vec<ProviderId>| BatchDeleteProviders { ids };
  let (one, other) = tokio::time::timeout(within, async {
    tokio::join!(
      batch(vec![p1.id.clone(), p2.id.clone()]).resolve(&args),
      batch(vec![p2.id.clone(), p1.id.clone()]).resolve(&args),
    )
  })
  .await
  .expect("opposite batches deadlocked");
  one.unwrap();
  other.unwrap();
  assert!(gone(&p1.id).await && gone(&p2.id).await);

  // ==== a purge racing a restore ====
  // The restore holds the row (uncommitted) while the purge starts:
  // the purge must decide on the restored row, archiving it again
  // with its sources kept, never releasing them first.
  let restored = provider("fpdr-restored").await.unwrap();
  set_source(&fs.id, &restored.id).await;
  fp::delete_provider(restored.id.0.clone()).await.unwrap();
  let mut tx = crate::db::pool().begin().await.unwrap();
  fp::restore_provider_on(&mut tx, restored.id.clone())
    .await
    .unwrap();
  let purge =
    tokio::spawn(fp::delete_provider(restored.id.0.clone()));
  // Until the purge waits on the restore's row lock.
  assert_blocked(&purge, &[backend_pid(&mut tx).await], "the purge")
    .await;
  tx.commit().await.unwrap();
  let archived = purge.await.unwrap().unwrap();
  assert!(archived.archived.is_some());
  assert_eq!(
    source_of(&fs.id).await,
    Some(restored.id.0.clone()),
    "an archive keeps the sources"
  );

  // Cleanup: purge the provider (releasing the source), then the
  // filesystem.
  fp::delete_provider(restored.id.0.clone()).await.unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
}

/// A filesystem key rotation takes the source provider's sync lock:
/// it waits for a sync in flight, which writes its files under the
/// keys it read when it started, and then converges them onto the
/// new key. It ran alongside the sync instead, and the files the
/// sync wrote after it stayed on the old key (`unrotated_nodes`).
pub(super) async fn sync_key_rotation_suite() {
  use std::time::Duration;

  use cicada_client::api::write::UpdateFilesystem;
  use mogh_resolver::Resolve as _;

  use crate::clients::git::{Git, GitRef};
  use crate::db::query::filesystem::SourceChange;
  use crate::db::query::filesystem_source as fs_source;
  use crate::db::query::provider as fp;
  use crate::db::sql::new_id;
  use crate::filesystem_providers::{
    Contents, apply_tree, git::GitContents, prepare,
    reconcile::SyncFile, sync_lock, valid_node_name,
  };

  let git = |dir: &std::path::Path, args: &[&str]| {
    std::process::Command::new("git")
      .args(args)
      .current_dir(dir)
      .env("GIT_AUTHOR_NAME", "t")
      .env("GIT_AUTHOR_EMAIL", "t@t")
      .env("GIT_COMMITTER_NAME", "t")
      .env("GIT_COMMITTER_EMAIL", "t@t")
      .output()
      .is_ok_and(|out| out.status.success())
  };
  let base = std::env::temp_dir()
    .join(format!("cicada-sync-rotation-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  let work = base.join("work");
  std::fs::create_dir_all(&work).unwrap();
  if !git(&work, &["init", "-b", "main"]) {
    eprintln!("SKIP sync_key_rotation_suite: no `git` CLI");
    return;
  }
  let client =
    Git::new(work.to_str().unwrap(), None, base.join("cache"));
  let commit = async |files: &[(&str, &str)], message: &str| {
    for (name, content) in files {
      std::fs::write(work.join(name), content).unwrap();
    }
    assert!(git(&work, &["add", "."]));
    assert!(git(&work, &["commit", "-m", message]));
    client.fetch(vec![GitRef::Head]).await.unwrap()[&GitRef::Head]
      .clone()
  };
  let c1 = commit(&[("a.txt", "a1"), ("b.txt", "b1")], "c1").await;
  // The next commit changes a.txt and adds c.txt.
  let c2 = commit(&[("a.txt", "a2"), ("c.txt", "c2")], "c2").await;
  let tree = async |commit: String| {
    client
      .tree(commit, String::new(), valid_node_name)
      .await
      .unwrap()
      .into_iter()
      .map(SyncFile::from)
      .collect::<Vec<_>>()
  };

  let old_key = seeded_memory_key("sync-rotation-old", 131).await;
  let new_key = seeded_memory_key("sync-rotation-new", 132).await;
  let fs = keyed_filesystem("sync-rotation-fs", &old_key.id).await;
  let provider = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("sync-rotation-host"),
    kind: cicada_client::entities::provider::ProviderKind::Git,
    endpoint: base.to_str().unwrap().to_string(),
    poll_interval_secs: 300,
    token_path: None,
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  let update = |encryption_key| UpdateFilesystem {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    source_environments: None,
    id: fs.id.clone(),
    name: None,
    checkpointing: None,
    interpolation: None,
    encryption_key,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
    clear_source: None,
  };
  query::filesystem::update_filesystem(
    &update(None),
    SourceChange::Set(fs_source::Source {
      environments: Vec::new(),
      filesystem: fs.id.clone(),
      provider: provider.id.clone(),
      repo: String::from("work"),
      git_ref: None,
      subpath: String::new(),
      synced_commit: None,
    }),
  )
  .await
  .unwrap();
  let source = || async {
    fs_source::get_source(&fs.id).await.unwrap().unwrap()
  };

  // Synced at C1, under the old key.
  let synced = source().await;
  apply_tree(
    &synced,
    prepare(&synced).await.unwrap(),
    tree(c1).await,
    &mut Contents::Git(GitContents::new(&client, &synced)),
  )
  .await
  .unwrap();

  // A sync of C2 in flight: it holds the provider's sync lock and
  // read the keys (the old one) before the key changes.
  let in_flight_guard = sync_lock(&provider.id.0).lock_owned().await;
  let in_flight = source().await;
  let prepared = prepare(&in_flight).await.unwrap();
  let admin = write_args(admin_client("sync-rotation-admin").await);
  let rotation = tokio::spawn({
    let request = update(Some(new_key.id.clone()));
    async move { request.resolve(&admin).await }
  });
  tokio::time::sleep(Duration::from_millis(300)).await;
  assert!(
    !rotation.is_finished(),
    "the rotation ran alongside the sync"
  );
  apply_tree(
    &in_flight,
    prepared,
    tree(c2).await,
    &mut Contents::Git(GitContents::new(&client, &in_flight)),
  )
  .await
  .unwrap();
  drop(in_flight_guard);

  let rotated = rotation.await.unwrap().unwrap();
  assert_eq!(
    rotated.encryption_key.map(|key| key.0),
    Some(new_key.id.0.clone())
  );
  assert_eq!(rotated.unrotated_nodes, 0);
  let files = query::node::list_filesystem_nodes(&fs.id)
    .await
    .unwrap()
    .into_iter()
    .map(|node| (node.name, node.encryption_key.map(|key| key.0)))
    .collect::<std::collections::BTreeMap<_, _>>();
  assert_eq!(
    files.keys().map(String::as_str).collect::<Vec<_>>(),
    ["a.txt", "b.txt", "c.txt"]
  );
  assert!(
    files
      .values()
      .all(|key| key.as_ref() == Some(&new_key.id.0)),
    "{files:?}"
  );

  let _ = std::fs::remove_dir_all(&base);
}

/// Repository caches go once no source references them, never from
/// under a sync: a source change removes the replaced repo's cache
/// (unless another source shares it), a filesystem purge the cache
/// its source used (an archive keeps it), an endpoint change the old
/// endpoint's caches (they are keyed by clone url), and the startup
/// sweep whatever is left without a source, also of providers gone
/// from the database — entries not named like caches stay. Every
/// removal waits for the provider's sync lock.
pub(super) async fn repo_cache_gc_suite() {
  use std::path::{Path, PathBuf};
  use std::time::Duration;

  use cicada_client::{
    api::write::{
      BatchDeleteFilesystems, CreateProvider, DeleteFilesystem,
      DeleteProvider, UpdateFilesystem, UpdateProvider,
    },
    entities::{
      filesystem::FilesystemId,
      provider::{ProviderId, ProviderKind, ProviderRecord},
    },
  };
  use mogh_resolver::Resolve as _;

  use crate::db::query::provider as fp;
  use crate::filesystem_providers::{git, sync_lock};

  let run_git = |dir: &Path, args: &[&str]| {
    std::process::Command::new("git")
      .args(args)
      .current_dir(dir)
      .env("GIT_AUTHOR_NAME", "t")
      .env("GIT_AUTHOR_EMAIL", "t@t")
      .env("GIT_COMMITTER_NAME", "t")
      .env("GIT_COMMITTER_EMAIL", "t@t")
      .output()
      .is_ok_and(|out| out.status.success())
  };
  let base = std::env::temp_dir()
    .join(format!("cicada-cache-gc-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  let repos = base.join("repos");
  for repo in ["one", "two"] {
    let work = repos.join(repo);
    std::fs::create_dir_all(&work).unwrap();
    if !run_git(&work, &["init", "-b", "main"]) {
      eprintln!("SKIP repo_cache_gc_suite: no `git` CLI");
      return;
    }
    std::fs::write(work.join(format!("{repo}.txt")), repo).unwrap();
    assert!(run_git(&work, &["add", "."]));
    assert!(run_git(&work, &["commit", "-m", repo]));
  }

  // An admin: the endpoint is a local path.
  let args = write_args(admin_client("cache-gc-admin").await);
  let key = seeded_memory_key("cache-gc-key", 141).await;
  let provider = CreateProvider {
    kms_id: None,
    auth_endpoint: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    cache_ttl_secs: None,
    credential_id: None,
    name: String::from("cache-gc-host"),
    kind: ProviderKind::Git,
    endpoint: repos.to_str().unwrap().to_string(),
    poll_interval_secs: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    jwt_path: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  let current = async || -> ProviderRecord {
    fp::get_provider(&provider.id.0).await.unwrap()
  };
  let cache = async |repo: &str| -> PathBuf {
    git::repo_cache_dir(&current().await, repo)
  };
  // Sourcing a filesystem through the api syncs it at once,
  // fetching into its repo's cache.
  let source = async |filesystem: &FilesystemId, repo: &str| {
    UpdateFilesystem {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      source_environments: None,
      id: filesystem.clone(),
      name: None,
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: Some(provider.id.clone()),
      repo: Some(String::from(repo)),
      git_ref: None,
      subpath: None,
      clear_source: None,
    }
    .resolve(&args)
    .await
    .unwrap()
  };
  let gone_within = async |path: PathBuf| {
    for _ in 0..250 {
      if !path.exists() {
        return;
      }
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("{path:?} was never removed");
  };

  let fs1 = keyed_filesystem("cache-gc-1", &key.id).await;
  let fs2 = keyed_filesystem("cache-gc-2", &key.id).await;
  let fs3 = keyed_filesystem("cache-gc-3", &key.id).await;
  let synced = source(&fs1.id, "one").await;
  assert!(synced.last_error.is_none(), "{:?}", synced.last_error);
  source(&fs2.id, "two").await;
  source(&fs3.id, "one").await;
  let (one, two) = (cache("one").await, cache("two").await);
  assert!(one.join("HEAD").exists() && two.join("HEAD").exists());

  // ==== a source change ====
  // fs2 moves to "one": nothing sources "two" any more.
  source(&fs2.id, "one").await;
  assert!(!two.exists(), "the replaced repo's cache is removed");
  assert!(one.exists(), "the shared cache stays");

  // ==== never from under a sync ====
  let stray = cache("three").await;
  std::fs::create_dir_all(&stray).unwrap();
  let in_flight = sync_lock(&provider.id.0).lock_owned().await;
  let collect = tokio::spawn({
    let provider = provider.id.0.clone();
    async move { git::collect_caches(&provider).await }
  });
  tokio::time::sleep(Duration::from_millis(300)).await;
  assert!(!collect.is_finished(), "collected beside a sync");
  assert!(stray.exists());
  drop(in_flight);
  collect.await.unwrap();
  assert!(!stray.exists(), "an unreferenced cache is removed");
  assert!(one.exists());

  // ==== filesystem purges ====
  // fs1 archived, then purged: fs2 and fs3 still source "one".
  for _ in 0..2 {
    DeleteFilesystem { id: fs1.id.clone() }
      .resolve(&args)
      .await
      .unwrap();
    git::collect_caches(&provider.id.0).await;
    assert!(one.exists(), "a cache still sourced stays");
  }
  // The last two archived: their sources (and the cache) stay...
  let both = BatchDeleteFilesystems {
    ids: vec![fs2.id.clone(), fs3.id.clone()],
  };
  both.clone().resolve(&args).await.unwrap();
  git::collect_caches(&provider.id.0).await;
  assert!(one.exists(), "archived filesystems keep their source");
  // ...until they are purged.
  both.resolve(&args).await.unwrap();
  gone_within(one.clone()).await;

  // ==== an endpoint change ====
  let fs4 = keyed_filesystem("cache-gc-4", &key.id).await;
  source(&fs4.id, "one").await;
  let old_endpoint = cache("one").await;
  assert!(old_endpoint.join("HEAD").exists());
  let moved = base.join("moved");
  assert!(
    std::process::Command::new("cp")
      .args(["-r", repos.to_str().unwrap(), moved.to_str().unwrap()])
      .status()
      .unwrap()
      .success()
  );
  UpdateProvider {
    auth_endpoint: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    certificate: None,
    certificate_key: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    cache_ttl_secs: None,
    credential_id: None,
    id: provider.id.clone(),
    name: None,
    endpoint: Some(moved.to_str().unwrap().to_string()),
    poll_interval_secs: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    clear_credential: None,
    jwt_path: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  let new_endpoint = cache("one").await;
  assert_ne!(old_endpoint, new_endpoint);
  assert!(
    !old_endpoint.exists(),
    "the old endpoint's cache is removed"
  );
  assert!(
    new_endpoint.join("HEAD").exists(),
    "the resync clones from the new endpoint"
  );

  // ==== the startup sweep ====
  let root = git::cache_root();
  // A purged provider's directory, a cache no source references,
  // and entries not named like caches.
  let purged = root.join(
    ProviderId::from_u128(crate::db::sql::new_id().as_u128()).0,
  );
  let purged_cache = purged.join(
    git::repo_cache_dir(&current().await, "purged")
      .file_name()
      .unwrap(),
  );
  std::fs::create_dir_all(&purged_cache).unwrap();
  let unreferenced = cache("unreferenced").await;
  std::fs::create_dir_all(&unreferenced).unwrap();
  let foreign = root.join("not-a-provider").join("x");
  std::fs::create_dir_all(&foreign).unwrap();
  let unnamed = new_endpoint.parent().unwrap().join("keep-me");
  std::fs::create_dir_all(&unnamed).unwrap();
  git::sweep_caches().await;
  assert!(!purged.exists(), "a purged provider's caches are removed");
  assert!(!unreferenced.exists());
  assert!(new_endpoint.exists(), "a sourced cache stays");
  assert!(
    foreign.exists() && unnamed.exists(),
    "foreign entries stay"
  );

  // Cleanup: the filesystem, then the provider (its purge removes
  // what is left of its caches).
  for _ in 0..2 {
    DeleteFilesystem { id: fs4.id.clone() }
      .resolve(&args)
      .await
      .unwrap();
  }
  for _ in 0..2 {
    DeleteProvider {
      id: provider.id.clone(),
    }
    .resolve(&args)
    .await
    .unwrap();
  }
  assert!(!new_endpoint.parent().unwrap().exists());
  let _ = std::fs::remove_dir_all(root.join("not-a-provider"));
  let _ = std::fs::remove_dir_all(&base);
  purge_key(&key.id).await;
}

/// Counts the transactions writing `nodes` rows, by statement kind:
/// a statement-level trigger records the transaction of each INSERT
/// / UPDATE statement on the table. Installed for one suite and
/// removed at its end.
pub(super) struct NodeWriteTransactions;

impl NodeWriteTransactions {
  pub(super) async fn install() -> NodeWriteTransactions {
    for statement in [
      "CREATE TABLE test_node_write_txs \
        (op TEXT NOT NULL, tx BIGINT NOT NULL)",
      "CREATE FUNCTION test_count_node_write_txs() RETURNS trigger \
        LANGUAGE plpgsql AS $$ BEGIN \
          INSERT INTO test_node_write_txs \
            VALUES (TG_OP, txid_current()); \
          RETURN NULL; \
        END $$",
      "CREATE TRIGGER test_count_node_write_txs \
        AFTER INSERT OR UPDATE ON nodes FOR EACH STATEMENT \
        EXECUTE FUNCTION test_count_node_write_txs()",
    ] {
      sqlx::query(statement)
        .execute(crate::db::pool())
        .await
        .unwrap();
    }
    NodeWriteTransactions
  }

  /// The distinct transactions that ran an `op` ('INSERT' /
  /// 'UPDATE') statement on nodes since the last [Self::clear].
  pub(super) async fn count(&self, op: &str) -> i64 {
    sqlx::query_scalar(
      "SELECT count(DISTINCT tx) FROM test_node_write_txs \
      WHERE op = $1",
    )
    .bind(op)
    .fetch_one(crate::db::pool())
    .await
    .unwrap()
  }

  pub(super) async fn clear(&self) {
    sqlx::query("DELETE FROM test_node_write_txs")
      .execute(crate::db::pool())
      .await
      .unwrap();
  }

  pub(super) async fn remove(self) {
    for statement in [
      "DROP TRIGGER test_count_node_write_txs ON nodes",
      "DROP FUNCTION test_count_node_write_txs()",
      "DROP TABLE test_node_write_txs",
    ] {
      sqlx::query(statement)
        .execute(crate::db::pool())
        .await
        .unwrap();
    }
  }
}

/// A provider sync writes its nodes in chunks of a transaction each
/// (`SYNC_CHUNK_NODES`), not a transaction per node: 600 files in
/// three folders create in 3 transactions, change in 3, and the
/// tree comes out as one write per node made it — parents, contents,
/// markers and perms. Archives batch the same way, and a batched
/// create refuses a destination a single create refuses.
pub(super) async fn batched_sync_writes_suite() {
  use cicada_client::{
    api::read::GetFilesystemFiles,
    entities::{
      InterpolationMode, node::NodeKind, provider::ProviderKind,
    },
  };
  use mogh_error::StatusCode;
  use mogh_resolver::Resolve as _;

  use crate::clients::git::{Git, GitRef};
  use crate::db::query::filesystem::SourceChange;
  use crate::db::query::filesystem_source as fs_source;
  use crate::db::query::node::{NewNode, NewNodeParent};
  use crate::db::query::provider as fp;
  use crate::db::sql::new_id;
  use crate::filesystem_providers::{
    Contents, SYNC_CHUNK_NODES, apply_tree, git::GitContents,
    prepare, reconcile::SyncFile, valid_node_name,
  };

  let run_git = |dir: &std::path::Path, args: &[&str]| {
    std::process::Command::new("git")
      .args(args)
      .current_dir(dir)
      .env("GIT_AUTHOR_NAME", "t")
      .env("GIT_AUTHOR_EMAIL", "t@t")
      .env("GIT_COMMITTER_NAME", "t")
      .env("GIT_COMMITTER_EMAIL", "t@t")
      .output()
      .is_ok_and(|out| out.status.success())
  };
  let base = std::env::temp_dir()
    .join(format!("cicada-batched-sync-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  let work = base.join("work");
  std::fs::create_dir_all(&work).unwrap();
  if !run_git(&work, &["init", "-b", "main"]) {
    eprintln!("SKIP batched_sync_writes_suite: no `git` CLI");
    return;
  }
  assert_eq!(SYNC_CHUNK_NODES, 256);
  let write_files = |generation: u32| {
    for d in 0..3 {
      let dir = work.join(format!("dir{d}"));
      std::fs::create_dir_all(&dir).unwrap();
      for f in 0..200 {
        std::fs::write(
          dir.join(format!("f{f:03}.txt")),
          format!("{d}/{f} v{generation}"),
        )
        .unwrap();
      }
    }
  };
  write_files(1);
  let chmod = |mode: u32| {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(
      work.join("run.sh"),
      std::fs::Permissions::from_mode(mode),
    )
    .unwrap();
  };
  std::fs::write(work.join("run.sh"), "#!/bin/sh\n").unwrap();
  chmod(0o755);
  assert!(run_git(&work, &["add", "."]));
  assert!(run_git(&work, &["commit", "-m", "c1"]));
  let client =
    Git::new(work.to_str().unwrap(), None, base.join("cache"));
  let head = async || {
    client.fetch(vec![GitRef::Head]).await.unwrap()[&GitRef::Head]
      .clone()
  };
  let tree = async |commit: String| {
    client
      .tree(commit, String::new(), valid_node_name)
      .await
      .unwrap()
      .into_iter()
      .map(SyncFile::from)
      .collect::<Vec<_>>()
  };

  let key = seeded_memory_key("batched-sync-key", 151).await;
  let fs = keyed_filesystem("batched-sync-fs", &key.id).await;
  let provider = fp::create_provider(fp::CreateProviderQuery {
    auth_endpoint: None,
    kms_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    certificate_path: None,
    certificate_key_path: None,
    cache_ttl_secs: 120,
    credential_id: None,
    id: new_id(),
    name: String::from("batched-sync-host"),
    kind: ProviderKind::Git,
    endpoint: base.to_str().unwrap().to_string(),
    poll_interval_secs: 300,
    token_path: None,
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  query::filesystem::update_filesystem(
    &cicada_client::api::write::UpdateFilesystem {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      source_environments: None,
      id: fs.id.clone(),
      name: None,
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: None,
      repo: None,
      git_ref: None,
      subpath: None,
      clear_source: None,
    },
    SourceChange::Set(fs_source::Source {
      environments: Vec::new(),
      filesystem: fs.id.clone(),
      provider: provider.id.clone(),
      repo: String::from("work"),
      git_ref: None,
      subpath: String::new(),
      synced_commit: None,
    }),
  )
  .await
  .unwrap();
  let sync = async |desired: Vec<SyncFile>| {
    let source =
      fs_source::get_source(&fs.id).await.unwrap().unwrap();
    apply_tree(
      &source,
      prepare(&source).await.unwrap(),
      desired,
      &mut Contents::Git(GitContents::new(&client, &source)),
    )
    .await
    .unwrap();
  };
  let admin =
    user_client("batched-sync-admin", true, Vec::new()).await;
  let files = async || {
    GetFilesystemFiles {
      filesystem: fs.id.clone(),
      path: String::new(),
    }
    .resolve(&read_args(admin.clone()))
    .await
    .unwrap()
    .into_iter()
    .map(|entry| (entry.path, (entry.data, entry.perm)))
    .collect::<std::collections::BTreeMap<_, _>>()
  };

  let writes = NodeWriteTransactions::install().await;

  // ==== the initial sync: 3 folders + 601 files ====
  let c1 = head().await;
  let desired = tree(c1.clone()).await;
  assert_eq!(desired.len(), 601);
  sync(desired.clone()).await;
  // 604 nodes, 256 a transaction.
  assert_eq!(writes.count("INSERT").await, 3);
  let synced = files().await;
  assert_eq!(synced.len(), 601);
  assert_eq!(
    synced["dir1/f150.txt"],
    (String::from("1/150 v1"), None)
  );
  assert_eq!(
    synced["run.sh"],
    (String::from("#!/bin/sh\n"), Some(0o755))
  );
  // Every file under its own folder (by name), with its marker.
  let nodes =
    query::node::list_filesystem_nodes(&fs.id).await.unwrap();
  let folders = nodes
    .iter()
    .filter(|node| matches!(node.kind, NodeKind::Folder))
    .map(|node| (node.inode, node.name.clone()))
    .collect::<std::collections::HashMap<_, _>>();
  assert_eq!(folders.len(), 3);
  let markers = desired
    .iter()
    .map(|file| (file.path.clone(), file.oid.clone()))
    .collect::<std::collections::HashMap<_, _>>();
  for node in
    nodes.iter().filter(|n| matches!(n.kind, NodeKind::File))
  {
    let path = match folders.get(&node.parent) {
      Some(folder) => format!("{folder}/{}", node.name),
      None => {
        assert_eq!(node.parent, 1, "{}", node.name);
        node.name.clone()
      }
    };
    assert_eq!(
      node.synced_oid.as_ref(),
      markers.get(&path),
      "{path}"
    );
    assert_eq!(node.interpolation, InterpolationMode::Inherit);
  }

  // ==== every text file changed: 600 writes, 256 a transaction ====
  write_files(2);
  assert!(run_git(&work, &["add", "."]));
  assert!(run_git(&work, &["commit", "-m", "c2"]));
  writes.clear().await;
  sync(tree(head().await).await).await;
  assert_eq!(writes.count("UPDATE").await, 3);
  assert_eq!(writes.count("INSERT").await, 0);
  let changed = files().await;
  assert_eq!(
    changed["dir2/f007.txt"],
    (String::from("2/7 v2"), None)
  );
  assert_eq!(changed["run.sh"].1, Some(0o755));

  // ==== a folder gone, and a perm changed ====
  std::fs::remove_dir_all(work.join("dir2")).unwrap();
  chmod(0o644);
  assert!(run_git(&work, &["add", "-A", "."]));
  assert!(run_git(&work, &["commit", "-m", "c3"]));
  writes.clear().await;
  sync(tree(head().await).await).await;
  // One archive (the folder, its files along), one metadata write.
  assert_eq!(writes.count("UPDATE").await, 2);
  let pruned = files().await;
  assert_eq!(pruned.len(), 401);
  assert!(!pruned.contains_key("dir2/f000.txt"));
  assert_eq!(pruned["run.sh"].1, None);
  writes.remove().await;

  // ==== a batched create refuses what a single create refuses ====
  let nodes =
    query::node::list_filesystem_nodes(&fs.id).await.unwrap();
  let file_inode = nodes
    .iter()
    .find(|node| node.name == "run.sh")
    .unwrap()
    .inode;
  let archived_folder = query::node::list_archived_nodes(
    Some(vec![fs.id.clone()]),
    Vec::new(),
    &[],
    Page::ALL,
  )
  .await
  .unwrap()
  .into_iter()
  .find(|archived| archived.node.name == "dir2")
  .unwrap()
  .node
  .inode;
  let folder = |parent: NewNodeParent, name: &str| NewNode {
    parent,
    name: String::from(name),
    perm: None,
    interpolation: None,
    file: None,
  };
  for (parent, status) in [
    (file_inode, StatusCode::BAD_REQUEST),
    (archived_folder, StatusCode::BAD_REQUEST),
    (999_999, StatusCode::NOT_FOUND),
  ] {
    let error = query::node::create_nodes(
      &fs.id,
      vec![
        folder(NewNodeParent::Inode(1), "batch-ok"),
        folder(NewNodeParent::Inode(parent), "batch-refused"),
      ],
    )
    .await
    .unwrap_err();
    assert_eq!(error.status, status, "under {parent}");
  }
  // A position naming no folder before it.
  assert!(
    query::node::create_nodes(
      &fs.id,
      vec![
        folder(NewNodeParent::Inode(1), "batch-a"),
        folder(NewNodeParent::Batch(1), "batch-b"),
      ],
    )
    .await
    .is_err()
  );
  // Nothing of the refused batches was written.
  let names = query::node::list_filesystem_nodes(&fs.id)
    .await
    .unwrap()
    .into_iter()
    .filter(|node| node.name.starts_with("batch-"))
    .count();
  assert_eq!(names, 0);

  // Cleanup: the filesystem (its nodes with it), the provider, the
  // key.
  purge_fs(&fs.id).await;
  for _ in 0..2 {
    fp::delete_provider(provider.id.0.clone()).await.unwrap();
  }
  purge_key(&key.id).await;
  let _ = std::fs::remove_dir_all(&base);
}
