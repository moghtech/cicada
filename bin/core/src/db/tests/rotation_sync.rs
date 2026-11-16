//! A key-wide rotation beside a provider sync.

use std::time::Duration;

use cicada_client::api::write::{
  RotateEncryptionKey, UpdateFilesystem,
};
use mogh_resolver::Resolve as _;

use super::*;
use crate::clients::git::{Git, GitRef};
use crate::db::query::filesystem::SourceChange;
use crate::db::query::filesystem_source as fs_source;
use crate::db::query::provider as fp;
use crate::db::sql::new_id;
use crate::filesystem_providers::{
  Contents, apply_tree, git::GitContents, prepare,
  reconcile::SyncFile, sync_lock, valid_node_name,
};

/// A key-wide rotation (RotateEncryptionKey) takes the sync locks
/// of the providers sourcing the filesystems on the key, as the
/// filesystem-wide one does: it waits for a sync in flight, which
/// writes its files under the keys it read when it started, and
/// then moves them onto the new key. It ran alongside the sync
/// instead: the files the sync wrote after it (an update, a
/// create) landed back on the old key, which then could not be
/// archived as the rotation meant.
pub(super) async fn key_rotation_sync_suite() {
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
    .join(format!("cicada-key-rotation-sync-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&base);
  let work = base.join("work");
  std::fs::create_dir_all(&work).unwrap();
  if !git(&work, &["init", "-b", "main"]) {
    eprintln!("SKIP key_rotation_sync_suite: no `git` CLI");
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

  let old_key = seeded_memory_key("krs-old", 171).await;
  let new_key = seeded_memory_key("krs-new", 172).await;
  let fs = keyed_filesystem("krs-fs", &old_key.id).await;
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
    name: String::from("krs-host"),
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
    &UpdateFilesystem {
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
  // read the keys (the old one) before the rotation.
  let in_flight_guard = sync_lock(&provider.id.0).lock_owned().await;
  let in_flight = source().await;
  let prepared = prepare(&in_flight).await.unwrap();
  let admin = write_args(admin_client("krs-admin").await);
  let rotation = tokio::spawn({
    let request = RotateEncryptionKey {
      from: old_key.id.clone(),
      to: new_key.id.clone(),
    };
    async move { request.resolve(&admin).await }
  });
  tokio::time::sleep(Duration::from_millis(300)).await;
  assert!(
    !rotation.is_finished(),
    "the key-wide rotation ran alongside the sync"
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
  assert_eq!(rotated.filesystems, 1);
  let fs_now = query::filesystem::get_filesystem(fs.id.0.clone())
    .await
    .unwrap();
  assert_eq!(
    fs_now.encryption_key.map(|key| key.0),
    Some(new_key.id.0.clone())
  );
  assert_eq!(fs_now.unrotated_nodes, 0);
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
  // Nothing rests under the old key any more: it can be archived.
  query::encryption_key::delete_encryption_key(old_key.id.0.clone())
    .await
    .unwrap();

  let _ = std::fs::remove_dir_all(&base);
}

/// The archive of an encryption key (DeleteEncryptionKey,
/// BatchDeleteEncryptionKeys) takes the sync locks of the providers
/// sourcing the filesystems on the key, as the key-wide rotation
/// does: a sync in flight read its keys when it started, and the
/// archive waits for it rather than leave it writing under a key
/// archived meanwhile (which the `refuse_archived_encryption_key`
/// trigger answers 409, failing the sync). An archived filesystem
/// doesn't hold the key's archive back, and still names it.
pub(super) async fn key_archive_sync_suite() {
  use cicada_client::api::write::{
    BatchDeleteEncryptionKeys, DeleteEncryptionKey,
  };
  use cicada_client::entities::encryption_key::EncryptionKeyId;

  let admin = admin_client("kas-admin").await;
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
    name: String::from("kas-host"),
    kind: cicada_client::entities::provider::ProviderKind::Git,
    endpoint: String::from("https://git.example.com"),
    poll_interval_secs: 300,
    token_path: None,
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  // An archived filesystem on the key, sourced by the provider.
  let sourced = async |name: &str, key: &EncryptionKeyId| {
    let fs = keyed_filesystem(name, key).await;
    query::filesystem::update_filesystem(
      &UpdateFilesystem {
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
        repo: String::from(name),
        git_ref: None,
        subpath: String::new(),
        synced_commit: None,
      }),
    )
    .await
    .unwrap();
    query::filesystem::delete_filesystem(fs.id.clone())
      .await
      .unwrap();
    fs
  };

  let mut filesystems = Vec::new();
  let mut keys = Vec::new();
  for (name, byte, batch) in
    [("kas-single", 181, false), ("kas-batched", 182, true)]
  {
    let key = seeded_memory_key(name, byte).await;
    filesystems.push(sourced(name, &key.id).await);
    let sourcing = fs_source::source_providers_of_keys(
      std::slice::from_ref(&key.id),
    )
    .await
    .unwrap()
    .into_iter()
    .map(|id| id.0)
    .collect::<Vec<_>>();
    assert_eq!(
      sourcing,
      std::slice::from_ref(&provider.id.0),
      "{name}"
    );
    // A sync of the provider in flight: its lock held.
    let in_flight = sync_lock(&provider.id.0).lock_owned().await;
    let archive = tokio::spawn({
      let args = write_args(admin.clone());
      let id = key.id.clone();
      async move {
        if batch {
          BatchDeleteEncryptionKeys { ids: vec![id] }
            .resolve(&args)
            .await
            .map(|mut keys| keys.pop().unwrap())
        } else {
          DeleteEncryptionKey { id }.resolve(&args).await
        }
      }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
      !archive.is_finished(),
      "{name}: the archive ran beside the sync in flight"
    );
    drop(in_flight);
    let archived = archive.await.unwrap().unwrap();
    assert!(archived.archived.is_some(), "{name}");
    keys.push(key);
  }

  for fs in filesystems {
    query::filesystem::delete_filesystem(fs.id.clone())
      .await
      .unwrap();
  }
  for _ in 0..2 {
    fp::delete_provider(provider.id.0.clone()).await.unwrap();
  }
  // Archived above: one more delete purges each.
  for key in keys {
    query::encryption_key::delete_encryption_key(key.id.0.clone())
      .await
      .unwrap();
    crate::encryption::encryption_keys().remove(&key.id.0);
  }
}
