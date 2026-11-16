//! The provider kinds and what they serve: a resource linked to a
//! provider whose kind does not serve it is refused, the resource
//! settings follow what the kind serves, an inline credential needs
//! its bootstrap key on every kind, and the listing filters by kind
//! and by what is served.

use cicada_client::{
  api::{
    read::ListProviders,
    write::{
      CreateEncryptionKey, CreateFilesystem, CreateProvider,
      CreateSecretMapping, RefreshProvider, TestProvider,
      TestRepository, UpdateEncryptionKey, UpdateFilesystem,
      UpdateProvider, UpdateSecretMapping,
    },
  },
  entities::{
    encryption_key::EncryptionKeyKind,
    provider::{
      ProviderId, ProviderKind, ProviderRecord, ProviderResource,
    },
    secret_mapping::SecretMappingMode,
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::db::{
  query,
  sql::{id_uuid, new_id},
};

/// A provider row of `kind`, written straight to the database (no
/// probe), on a credential file with the extras its kind requires
/// (a git host holds no credential).
pub(super) fn provider_row_query(
  name: &str,
  kind: ProviderKind,
  endpoint: &str,
) -> query::provider::CreateProviderQuery {
  query::provider::CreateProviderQuery {
    id: new_id(),
    name: String::from(name),
    kind,
    endpoint: String::from(endpoint),
    auth_endpoint: matches!(kind, ProviderKind::Barbican)
      .then(|| String::from("https://keystone.pk.invalid:5000")),
    kms_id: matches!(kind, ProviderKind::OvhKms)
      .then(|| String::from("0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0")),
    credential_id: match kind {
      ProviderKind::Barbican => Some(String::from("pk-app-cred")),
      ProviderKind::Cicada => Some(String::from("K_pk_remote_K")),
      _ => None,
    },
    token_path: (!matches!(kind, ProviderKind::Git))
      .then(|| String::from("/run/secrets/pk-token")),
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
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
  }
}

/// A CreateProvider body of `kind` with nothing but the connection.
fn create_body(
  name: &str,
  kind: ProviderKind,
  endpoint: &str,
) -> CreateProvider {
  CreateProvider {
    name: String::from(name),
    kind,
    endpoint: String::from(endpoint),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
    cache_ttl_secs: None,
    poll_interval_secs: None,
  }
}

/// An UpdateProvider body changing nothing.
fn update_body(id: &ProviderId) -> UpdateProvider {
  UpdateProvider {
    id: id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: None,
    credential_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
    cache_ttl_secs: None,
    poll_interval_secs: None,
    clear_credential: None,
  }
}

/// A 400 whose message holds `needle`.
fn refused<T>(res: mogh_error::Result<T>, needle: &str, what: &str) {
  let err = match res {
    Ok(_) => panic!("{what}: must be refused"),
    Err(err) => err,
  };
  assert_eq!(
    err.status,
    StatusCode::BAD_REQUEST,
    "{what}: {:#}",
    err.error
  );
  let message = format!("{:#}", err.error);
  assert!(message.contains(needle), "{what}: {message}");
}

fn endpoint_of(kind: ProviderKind) -> &'static str {
  match kind {
    ProviderKind::Git => "https://git.pk.invalid",
    _ => "https://pk.invalid",
  }
}

/// What each kind serves, and what the write api makes of it.
pub(super) async fn provider_kinds_suite() {
  let admin_user = user_client("pk-admin", true, Vec::new()).await;
  let admin = write_args(admin_user.clone());
  let reads = read_args(admin_user);
  // Moving a key to another provider is an admin's.
  let super_admin = write_args(admin_client("pk-super").await);
  let key = seeded_memory_key("pk-key", 181).await;
  let other_key = seeded_memory_key("pk-key-2", 182).await;
  let env = environment("pk-env").await;

  // ==== one stored provider per kind, serving what its kind does ====
  let mut providers: Vec<(ProviderKind, ProviderRecord)> = Vec::new();
  for kind in ProviderKind::ALL.iter().copied() {
    let provider =
      query::provider::create_provider(provider_row_query(
        &format!("pk-{kind}").to_lowercase(),
        kind,
        endpoint_of(kind),
      ))
      .await
      .unwrap();
    assert_eq!(provider.serves, kind.serves(), "{kind}");
    providers.push((kind, provider));
  }
  let of = |kind: ProviderKind| -> ProviderId {
    providers
      .iter()
      .find(|(k, _)| *k == kind)
      .map(|(_, p)| p.id.clone())
      .unwrap()
  };
  let (ovh, barbican, vault, cicada, git) = (
    of(ProviderKind::OvhKms),
    of(ProviderKind::Barbican),
    of(ProviderKind::Vault),
    of(ProviderKind::Cicada),
    of(ProviderKind::Git),
  );

  // ==== the link sites refuse a kind serving something else ====
  // An External key on a git host.
  refused(
    CreateEncryptionKey {
      name: String::from("pk-key-on-git"),
      kind: EncryptionKeyKind::External,
      key: None,
      path: None,
      provider: Some(git.clone()),
      key_id: None,
      kms: false,
      default: false,
      app: false,
      cipher: None,
      parts: Vec::new(),
    }
    .resolve(&admin)
    .await,
    "serve no encryption keys",
    "a key on a Git provider",
  );
  // A mapping on a KMS or a git host.
  for (provider, label) in [(&ovh, "OvhKms"), (&git, "Git")] {
    refused(
      CreateSecretMapping {
        name: format!("pk-mapping-{label}"),
        environment: env.clone(),
        provider: provider.clone(),
        position: None,
        mode: None,
        path: Some(String::from("kv/pk")),
        field: None,
      }
      .resolve(&admin)
      .await,
      "serve no secrets",
      &format!("a mapping on a {label} provider"),
    );
  }
  // A source on a KMS or a secret store.
  for (provider, label) in
    [(&ovh, "OvhKms"), (&barbican, "Barbican"), (&vault, "Vault")]
  {
    refused(
      CreateFilesystem {
        provider: Some(provider.clone()),
        repo: Some(String::from("org/pk")),
        encryption_key: Some(key.id.clone()),
        ..filesystem_body(&format!("pk-fs-{label}"))
      }
      .resolve(&admin)
      .await,
      "serve no filesystems",
      &format!("a source on a {label} provider"),
    );
  }
  // The moves: a mapping, a source and a key moved onto a kind
  // serving something else.
  let mapping = query::secret_mapping::create_secret_mapping(
    query::secret_mapping::CreateSecretMappingQuery {
      id: new_id(),
      name: String::from("pk-mapping"),
      environment: id_uuid(&env).unwrap(),
      provider: id_uuid(&vault).unwrap(),
      position: 0,
      mode: SecretMappingMode::Map,
      path: String::from("kv/pk"),
      field: None,
    },
  )
  .await
  .unwrap();
  refused(
    UpdateSecretMapping {
      id: mapping.id.clone(),
      name: None,
      environment: None,
      provider: Some(git.clone()),
      position: None,
      mode: None,
      path: None,
      field: None,
    }
    .resolve(&admin)
    .await,
    "serve no secrets",
    "a mapping moved onto a Git provider",
  );
  let fs = filesystem("pk-fs").await;
  refused(
    UpdateFilesystem {
      checkpoint_retention: None,
      clear_checkpoint_retention: None,
      id: fs.id.clone(),
      name: None,
      checkpointing: None,
      interpolation: None,
      encryption_key: None,
      provider: Some(vault.clone()),
      repo: Some(String::from("org/pk")),
      git_ref: None,
      subpath: None,
      source_environments: None,
      clear_source: None,
    }
    .resolve(&admin)
    .await,
    "serve no filesystems",
    "a filesystem sourced from a Vault provider",
  );
  let external = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      kind: EncryptionKeyKind::External,
      path: None,
      key: Some(String::from("secret/cicada/pk-external")),
      provider: Some(id_uuid(&vault).unwrap()),
      ..disk_key_query("pk-external")
    },
  )
  .await
  .unwrap();
  refused(
    UpdateEncryptionKey {
      provider: Some(git.clone()),
      ..set_default_key(&external.id, false)
    }
    .resolve(&super_admin)
    .await,
    "can only move to another 'Vault' provider",
    "a key moved onto a Git provider",
  );
  // The provider actions of a kind serving something else.
  refused(
    TestRepository {
      provider: vault.clone(),
      repo: String::from("org/pk"),
    }
    .resolve(&admin)
    .await,
    "cannot serve filesystems",
    "TestRepository on a Vault provider",
  );
  refused(
    RefreshProvider { id: vault.clone() }.resolve(&admin).await,
    "cannot serve filesystems",
    "RefreshProvider on a Vault provider",
  );
  refused(
    TestProvider { id: git.clone() }.resolve(&admin).await,
    "names no repository",
    "TestProvider on a Git provider",
  );

  // ==== the resource settings follow what the kind serves ====
  refused(
    CreateProvider {
      cache_ttl_secs: Some(5),
      ..create_body(
        "pk-git-ttl",
        ProviderKind::Git,
        endpoint_of(ProviderKind::Git),
      )
    }
    .resolve(&admin)
    .await,
    "'cache_ttl_secs' only applies to providers serving secrets",
    "a cache ttl on a Git provider",
  );
  refused(
    CreateProvider {
      poll_interval_secs: Some(5),
      ..create_body(
        "pk-vault-poll",
        ProviderKind::Vault,
        endpoint_of(ProviderKind::Vault),
      )
    }
    .resolve(&admin)
    .await,
    "'poll_interval_secs' only applies to providers serving filesystems",
    "a poll interval on a Vault provider",
  );
  refused(
    UpdateProvider {
      cache_ttl_secs: Some(5),
      ..update_body(&git)
    }
    .resolve(&admin)
    .await,
    "'cache_ttl_secs' only applies to providers serving secrets",
    "a cache ttl set on a Git provider",
  );
  refused(
    UpdateProvider {
      poll_interval_secs: Some(5),
      ..update_body(&vault)
    }
    .resolve(&admin)
    .await,
    "'poll_interval_secs' only applies to providers serving filesystems",
    "a poll interval set on a Vault provider",
  );
  // A kind serving both takes both.
  let both = UpdateProvider {
    cache_ttl_secs: Some(7),
    poll_interval_secs: Some(0),
    ..update_body(&cicada)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(both.cache_ttl_secs, 7);
  assert_eq!(both.poll_interval_secs, 0);

  // ==== an inline credential goes under the default key, on every kind ====
  // The suite's key is the default meanwhile, the previous flag
  // holder (if any: the lookup falls back to the newest key)
  // restored below.
  let previous_default =
    query::encryption_key::maybe_default_encryption_key()
      .await
      .unwrap()
      .filter(|previous| previous.default);
  set_default_key(&key.id, true)
    .resolve(&admin)
    .await
    .unwrap();
  let created = CreateProvider {
    credential: Some(String::from("pk-token")),
    ..create_body(
      "pk-git-inline",
      ProviderKind::Git,
      endpoint_of(ProviderKind::Git),
    )
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(created.credential_set);
  assert_eq!(
    created.encryption_key.as_ref().map(|k| k.0.as_str()),
    Some(key.id.0.as_str()),
    "a create without a key seals under the default key"
  );
  // A provider holding no credential (nothing to inherit) takes the
  // default key too; one naming a key takes that one.
  let stored = UpdateProvider {
    credential: Some(String::from("pk-token")),
    ..update_body(&git)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert!(stored.credential_set);
  assert_eq!(
    stored.encryption_key.as_ref().map(|k| k.0.as_str()),
    Some(key.id.0.as_str())
  );
  let moved = UpdateProvider {
    credential: Some(String::from("pk-token-2")),
    encryption_key: Some(other_key.id.clone()),
    ..update_body(&git)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    moved.encryption_key.as_ref().map(|k| k.0.as_str()),
    Some(other_key.id.0.as_str())
  );
  // A re-entered credential keeps the provider's own key, not the
  // default.
  let kept = UpdateProvider {
    credential: Some(String::from("pk-token-3")),
    ..update_body(&git)
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    kept.encryption_key.as_ref().map(|k| k.0.as_str()),
    Some(other_key.id.0.as_str())
  );
  // A key alone has nothing to seal.
  refused(
    UpdateProvider {
      encryption_key: Some(other_key.id.clone()),
      ..update_body(&barbican)
    }
    .resolve(&admin)
    .await,
    "'encryption_key' only applies alongside",
    "a bootstrap key without a credential",
  );
  match previous_default {
    Some(previous) => {
      set_default_key(&previous.id, true)
        .resolve(&admin)
        .await
        .unwrap();
    }
    None => {
      set_default_key(&key.id, false)
        .resolve(&admin)
        .await
        .unwrap();
    }
  }
  providers.push((ProviderKind::Git, created));

  // ==== the listing filters by kind and by what is served ====
  let names = async |kind: Option<ProviderKind>,
                     serves: Option<ProviderResource>| {
    let mut names = ListProviders {
      terms: vec![String::from("pk-")],
      kind,
      serves,
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
    }
    .resolve(&reads)
    .await
    .unwrap()
    .into_iter()
    .map(|p| p.name)
    .collect::<Vec<_>>();
    names.sort();
    names
  };
  let all = [
    "pk-barbican",
    "pk-cicada",
    "pk-git",
    "pk-git-inline",
    "pk-ovhkms",
    "pk-vault",
  ];
  assert_eq!(names(None, None).await, all);
  assert_eq!(
    names(Some(ProviderKind::Git), None).await,
    ["pk-git", "pk-git-inline"]
  );
  assert_eq!(
    names(None, Some(ProviderResource::EncryptionKeys)).await,
    ["pk-barbican", "pk-cicada", "pk-ovhkms", "pk-vault"]
  );
  assert_eq!(
    names(None, Some(ProviderResource::Secrets)).await,
    ["pk-barbican", "pk-cicada", "pk-vault"]
  );
  assert_eq!(
    names(None, Some(ProviderResource::Filesystems)).await,
    ["pk-cicada", "pk-git", "pk-git-inline"]
  );
  assert_eq!(
    names(
      Some(ProviderKind::Cicada),
      Some(ProviderResource::Filesystems)
    )
    .await,
    ["pk-cicada"]
  );
  assert!(
    names(Some(ProviderKind::Git), Some(ProviderResource::Secrets))
      .await
      .is_empty()
  );

  // ==== cleanup ====
  purge_fs(&fs.id).await;
  purge_key(&external.id).await;
  for (_, provider) in providers {
    for _ in 0..2 {
      query::provider::delete_provider(provider.id.0.clone())
        .await
        .unwrap();
    }
  }
}
