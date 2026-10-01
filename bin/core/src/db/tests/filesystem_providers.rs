use super::*;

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
      filesystem_provider::{
        FilesystemProviderId, FilesystemProviderKind,
      },
      node::NodeKind,
    },
  };

  use crate::db::query::filesystem::SourceChange;
  use crate::db::query::filesystem_provider as fp;
  use crate::db::query::filesystem_source as fs_source;
  use crate::db::sql::new_id;

  let fs_a = filesystem("fp-a").await;
  let fs_b = filesystem("fp-b").await;

  let source = |filesystem: &FilesystemId,
                provider: &FilesystemProviderId,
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
  let provider = fp::create_filesystem_provider(
    fp::CreateFilesystemProviderQuery {
      credential_id: None,
      id: new_id(),
      name: String::from("host"),
      kind: FilesystemProviderKind::Git,
      endpoint: String::from("https://example.com"),
      poll_interval_secs: 300,
      token_path: None,
      encryption_key: None,
      credential: None,
    },
  )
  .await
  .unwrap();
  assert_eq!(fp::count_filesystem_providers().await.unwrap(), 1);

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
    fp::get_filesystem_provider(&provider.id.0)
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
  let provider2 = fp::create_filesystem_provider(
    fp::CreateFilesystemProviderQuery {
      credential_id: None,
      id: new_id(),
      name: String::from("host2"),
      kind: FilesystemProviderKind::Git,
      endpoint: String::from("https://example.org"),
      poll_interval_secs: 300,
      token_path: None,
      encryption_key: None,
      credential: None,
    },
  )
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
  fp::delete_filesystem_provider(provider2.id.0.clone())
    .await
    .unwrap();
  fp::delete_filesystem_provider(provider2.id.0.clone())
    .await
    .unwrap();

  // Poll query: interval 0 is never due; 300 with a stale sync
  // is. (provider2 is gone; only `provider` can be due.)
  fp::update_filesystem_provider(
    fp::UpdateFilesystemProviderQuery {
      clear_credential_id: false,
      credential_id: None,
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      poll_interval_secs: Some(0),
      token_path: None,
    },
    fp::UpdateCredential::Keep,
    |_| Ok(()),
  )
  .await
  .unwrap();
  assert!(
    fp::list_filesystem_providers_to_sync()
      .await
      .unwrap()
      .is_empty()
  );
  fp::update_filesystem_provider(
    fp::UpdateFilesystemProviderQuery {
      clear_credential_id: false,
      credential_id: None,
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      poll_interval_secs: Some(300),
      token_path: None,
    },
    fp::UpdateCredential::Keep,
    |_| Ok(()),
  )
  .await
  .unwrap();
  // last_sync was just now: not due yet.
  assert!(
    fp::list_filesystem_providers_to_sync()
      .await
      .unwrap()
      .is_empty()
  );
  sqlx::query(
    "UPDATE filesystem_providers \
    SET last_sync = now() - interval '1 hour' WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&provider.id).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(
    fp::list_filesystem_providers_to_sync().await.unwrap().len(),
    1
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
  fp::update_filesystem_provider(
    fp::UpdateFilesystemProviderQuery {
      clear_credential_id: false,
      credential_id: None,
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      poll_interval_secs: None,
      token_path: None,
    },
    fp::UpdateCredential::Inline(
      key_id.clone(),
      encrypted_data("fp"),
    ),
    |_| Ok(()),
  )
  .await
  .unwrap();
  let stored = fp::get_filesystem_provider_credential(&provider.id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(stored.data, "fp-data");
  assert!(
    query::encryption_key::encryption_key_in_use(
      crate::db::pool(),
      &key_id
    )
    .await
    .unwrap()
  );
  // Clear drops the credential (public repositories).
  fp::update_filesystem_provider(
    fp::UpdateFilesystemProviderQuery {
      clear_credential_id: false,
      credential_id: None,
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      poll_interval_secs: None,
      token_path: None,
    },
    fp::UpdateCredential::Clear,
    |_| Ok(()),
  )
  .await
  .unwrap();
  assert!(
    fp::get_filesystem_provider_credential(&provider.id)
      .await
      .unwrap()
      .is_none()
  );

  // A node with a synced marker, to verify releases clear it.
  let node = query::node::create_node(
    crate::db::query::node::CreateNodeQuery {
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
  query::node::update_node_from_sync(
    node.id.clone(),
    key_id.clone(),
    encrypted_data("blob"),
    4,
    "oid-1",
    None,
    None,
  )
  .await
  .unwrap();

  // Clearing the source releases the filesystem: it is
  // hand-managed again, and its synced markers are cleared so a
  // later re-source must not trust the stale oids.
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
    node.id.clone(),
    key_id.clone(),
    encrypted_data("blob"),
    4,
    "oid-1",
    None,
    None,
  )
  .await
  .unwrap();

  // Archiving the provider keeps the sources (the guard still
  // names the archived holder).
  let archived =
    fp::delete_filesystem_provider(provider.id.0.clone())
      .await
      .unwrap();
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
    fp::list_archived_filesystem_providers(&[], Page::ALL)
      .await
      .unwrap()
      .len(),
    1
  );

  // Restore resumes with the sources intact.
  let restored = fp::restore_filesystem_provider(provider.id.clone())
    .await
    .unwrap();
  assert!(restored.archived.is_none());
  assert_eq!(
    fs_source::list_provider_sources(&provider.id)
      .await
      .unwrap()
      .len(),
    2
  );

  // Purge releases the sources and clears the synced markers.
  fp::delete_filesystem_provider(provider.id.0.clone())
    .await
    .unwrap();
  fp::delete_filesystem_provider(provider.id.0.clone())
    .await
    .unwrap();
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

  // A credential move is compare-and-swap on the envelope it read
  // (like every other envelope move): an UpdateFilesystemProvider
  // that stored a fresh token in between is never silently
  // reverted to the old one.
  let cas = fp::create_filesystem_provider(
    fp::CreateFilesystemProviderQuery {
      credential_id: None,
      id: new_id(),
      name: String::from("host-cas"),
      kind: FilesystemProviderKind::Git,
      endpoint: String::from("https://example.com"),
      poll_interval_secs: 300,
      token_path: None,
      encryption_key: Some(crate::db::sql::id_uuid(&key_id).unwrap()),
      credential: Some(encrypted_data("fp-cas")),
    },
  )
  .await
  .unwrap();
  let read = fp::get_filesystem_provider_credential(&cas.id)
    .await
    .unwrap()
    .unwrap();
  // The concurrent credential update lands after the move read
  // the envelope it means to rewrap.
  assert!(
    fp::update_filesystem_provider_credential_if(
      &cas.id,
      &key_id,
      encrypted_data("fp-cas-new"),
      &read.key,
    )
    .await
    .unwrap()
  );
  let refused =
    crate::api::write::filesystem_provider::store_moved_credential(
      &cas.id,
      &key_id,
      encrypted_data("fp-cas-moved"),
      &read.key,
    )
    .await
    .expect_err("a move from a stale read must not land");
  assert_eq!(refused.status, axum::http::StatusCode::CONFLICT);
  let current = fp::get_filesystem_provider_credential(&cas.id)
    .await
    .unwrap()
    .unwrap();
  assert_eq!(
    current.data, "fp-cas-new-data",
    "the concurrent credential survives the refused move"
  );
  // Guarded on the envelope the row actually holds, it lands.
  crate::api::write::filesystem_provider::store_moved_credential(
    &cas.id,
    &key_id,
    encrypted_data("fp-cas-moved"),
    &current.key,
  )
  .await
  .unwrap();
  assert_eq!(
    fp::get_filesystem_provider_credential(&cas.id)
      .await
      .unwrap()
      .unwrap()
      .data,
    "fp-cas-moved-data"
  );

  // Endpoints never carry URL userinfo: the GitHub / GitLab
  // `https://<token>@github.com` shortcut would publish the token
  // as the filesystem's `link` (and in connection errors). 400 at
  // create and at update, alongside the cleartext-http refusal.
  use cicada_client::api::write::{
    CreateFilesystemProvider, UpdateFilesystemProvider,
  };
  use mogh_resolver::Resolve as _;
  let args =
    write_args(super_admin_client("fp-endpoint-admin").await);
  let refused = CreateFilesystemProvider {
    credential_id: None,
    name: String::from("host-userinfo"),
    kind: Some(FilesystemProviderKind::Git),
    endpoint: String::from("https://ghp_token@github.com"),
    poll_interval_secs: None,
    credential: None,
    encryption_key: None,
    token_path: None,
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
  let refused = UpdateFilesystemProvider {
    credential_id: None,
    id: cas.id.clone(),
    name: None,
    endpoint: Some(String::from("https://user:password@example.com")),
    poll_interval_secs: None,
    credential: None,
    encryption_key: None,
    token_path: None,
    clear_credential: None,
  }
  .resolve(&args)
  .await
  .expect_err("userinfo endpoints are refused");
  assert_eq!(refused.status, axum::http::StatusCode::BAD_REQUEST);
  assert_eq!(
    fp::get_filesystem_provider(&cas.id.0)
      .await
      .unwrap()
      .endpoint,
    "https://example.com",
    "the refused update leaves the endpoint alone"
  );
  fp::delete_filesystem_provider(cas.id.0.clone())
    .await
    .unwrap();

  // Cicada providers (another Cicada Core) are reached over
  // http(s) (never a local path or file://, not even from a super
  // admin), always hold a credential, and take a
  // `credential_id` (the remote api key; git carries none). A
  // config that cannot work is refused before anything reaches the
  // remote (400, nothing created).
  let signing =
    mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Signature)
      .unwrap();
  let cicada = |endpoint: &str| CreateFilesystemProvider {
    credential_id: None,
    name: String::from("fp-cicada-refused"),
    kind: Some(FilesystemProviderKind::Cicada),
    endpoint: String::from(endpoint),
    poll_interval_secs: None,
    credential: Some(signing.private.as_str().to_string()),
    encryption_key: None,
    token_path: None,
  };
  let providers = fp::count_filesystem_providers().await.unwrap();
  for (request, expected) in [
    // http passes the rules (like for Cicada secret providers):
    // the verification then fails at the connection.
    (
      cicada("http://127.0.0.1:1"),
      "Filesystem provider verification failed",
    ),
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
      CreateFilesystemProvider {
        credential: None,
        ..cicada("https://cicada.example.com")
      },
      "require a credential",
    ),
    (
      CreateFilesystemProvider {
        credential_id: Some(String::from("role-id")),
        ..cicada("https://cicada.example.com")
      },
      "must be the remote api key (K_…_K)",
    ),
    (
      CreateFilesystemProvider {
        credential: Some(String::from("S_fp_cicada_secret_S")),
        ..cicada("https://cicada.example.com")
      },
      "looks like an api key",
    ),
    (
      CreateFilesystemProvider {
        credential_id: Some(String::from("K_fp_cicada_K")),
        credential: Some(String::from("K_fp_cicada_K:S_fp_cicada_S")),
        ..cicada("https://cicada.example.com")
      },
      "goes in 'credential_id'",
    ),
    (
      CreateFilesystemProvider {
        kind: Some(FilesystemProviderKind::Git),
        credential_id: Some(String::from("K_fp_git_K")),
        credential: None,
        ..cicada("https://git.example.com")
      },
      "'credential_id' only applies to Cicada providers",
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
  assert_eq!(
    fp::count_filesystem_providers().await.unwrap(),
    providers
  );

  // An update syncs the sourced filesystems inline only when it
  // changes how the repositories are reached (compared against the
  // stored record), not on a rename or on the current values sent
  // again. A provider without sources still stamps `last_sync`
  // when it syncs, which is what this watches.
  let resync = CreateFilesystemProvider {
    credential_id: None,
    name: String::from("fp-resync"),
    kind: Some(FilesystemProviderKind::Git),
    endpoint: String::from("https://resync.example.com"),
    poll_interval_secs: None,
    credential: None,
    encryption_key: None,
    token_path: Some(String::from("/var/lib/cicada/resync-token")),
  }
  .resolve(&args)
  .await
  .unwrap();
  assert!(resync.last_sync.is_none());
  let update = |name: Option<&str>,
                endpoint: Option<&str>,
                token_path: Option<&str>,
                clear_credential: Option<bool>| {
    UpdateFilesystemProvider {
      credential_id: None,
      id: resync.id.clone(),
      name: name.map(String::from),
      endpoint: endpoint.map(String::from),
      poll_interval_secs: None,
      credential: None,
      encryption_key: None,
      token_path: token_path.map(String::from),
      clear_credential,
    }
  };
  let last_sync = async || {
    fp::get_filesystem_provider(&resync.id.0)
      .await
      .unwrap()
      .last_sync
  };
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
  fp::delete_filesystem_provider(resync.id.0.clone())
    .await
    .unwrap();
  fp::delete_filesystem_provider(resync.id.0.clone())
    .await
    .unwrap();
  fp::delete_filesystem_provider(cas.id.0.clone())
    .await
    .unwrap();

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
  use crate::db::query::filesystem_provider as fp;
  use crate::db::query::filesystem_source as fs_source;
  use crate::db::sql::new_id;

  let args = write_args(
    user_client("managed-archive-admin", true, Vec::new()).await,
  );

  let fs = filesystem("managed-archive-fs").await;

  // Local nodes from before the conversion: a folder holding a
  // file, plus two loose files.
  let create = |parent: u64, name: &str, kind: NodeKind| {
    query::node::create_node(query::node::CreateNodeQuery {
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
  let provider = fp::create_filesystem_provider(
    fp::CreateFilesystemProviderQuery {
      credential_id: None,
      id: new_id(),
      name: String::from("managed-archive-host"),
      kind: cicada_client::entities::filesystem_provider::FilesystemProviderKind::Git,
      endpoint: String::from("https://example.com"),
      poll_interval_secs: 300,
      token_path: None,
      encryption_key: None,
      credential: None,
    },
  )
  .await
  .unwrap();
  query::filesystem::update_filesystem(
    &cicada_client::api::write::UpdateFilesystem {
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
    format!("{err:?}").contains("sourced from filesystem provider"),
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
    format!("{err:?}").contains("sourced from filesystem provider"),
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
    format!("{err:?}").contains("sourced from filesystem provider"),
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
    format!("{err:?}").contains("sourced from filesystem provider"),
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
    format!("{err:?}").contains("sourced from filesystem provider"),
    "{err:?}"
  );

  // Cleanup: purge the provider (releases the source), then the
  // filesystem.
  fp::delete_filesystem_provider(provider.id.0.clone())
    .await
    .unwrap();
  fp::delete_filesystem_provider(provider.id.0.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id.clone())
    .await
    .unwrap();
  query::filesystem::delete_filesystem(fs.id).await.unwrap();
}
