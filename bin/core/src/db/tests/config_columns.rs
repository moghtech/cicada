//! The `config` columns ([crate::db::config]): the settings a table
//! holds as one json object, typed by Core. The provider settings
//! live in one. A create stores the settings in use. An update
//! merges the fields it names into the stored object and leaves
//! the rest as stored, the fields only a newer Cicada knows
//! included. The query layer holds every write to the rule of which
//! kinds accept which setting, the CHECKs' part while the settings
//! were columns.

use cicada_client::{
  api::write::UpdateProvider,
  entities::provider::{ProviderId, ProviderKind, ProviderRecord},
};
use mogh_error::StatusCode;
use serde_json::json;

use super::*;
use crate::db::{
  query::provider::{
    self, ClearFields, CreateProviderQuery, UpdateCredential,
  },
  sql::{id_uuid, new_id},
};

/// A provider of the kind on a token file, with no setting.
fn query(name: &str, kind: ProviderKind) -> CreateProviderQuery {
  CreateProviderQuery {
    id: new_id(),
    name: String::from(name),
    kind,
    endpoint: String::from("https://cc.example.com"),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    namespace: None,
    kv_mount: None,
    auth_mount: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    token_path: Some(String::from("/run/secrets/cc")),
    certificate_path: None,
    certificate_key_path: None,
    jwt_path: None,
    encryption_key: None,
    credential: None,
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
  }
}

/// An update changing nothing.
fn blank(id: &ProviderId) -> UpdateProvider {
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

/// The update through the query layer, past the handlers.
async fn update(
  body: UpdateProvider,
  clears: ClearFields,
) -> mogh_error::Result<ProviderRecord> {
  provider::update_provider(
    body,
    UpdateCredential::Keep,
    clears,
    |_, _| Ok(()),
    |_| Ok(()),
  )
  .await
}

/// The row's `config`, as stored.
async fn stored(id: &ProviderId) -> serde_json::Value {
  sqlx::query_scalar("SELECT config FROM providers WHERE id = $1")
    .bind(id_uuid(id).unwrap())
    .fetch_one(crate::db::pool())
    .await
    .unwrap()
}

/// A 400 whose message holds `needle`.
fn refused<T>(res: mogh_error::Result<T>, needle: &str) {
  let e = match res {
    Ok(_) => panic!("must be refused: {needle}"),
    Err(e) => e,
  };
  assert_eq!(e.status, StatusCode::BAD_REQUEST, "{:#}", e.error);
  assert!(
    format!("{:#}", e.error).contains(needle),
    "{needle}: {:#}",
    e.error
  );
}

pub(super) async fn config_columns_suite() {
  // A create stores the settings in use, and no null for the rest.
  let vault = provider::create_provider(CreateProviderQuery {
    namespace: Some(String::from("team-a")),
    kv_mount: Some(String::from("secret")),
    credential_id: Some(String::from("role-id")),
    cache_ttl_secs: 60,
    ..query("cc-vault", ProviderKind::Vault)
  })
  .await
  .unwrap();
  assert_eq!(
    stored(&vault.id).await,
    json!({
      "namespace": "team-a",
      "kv_mount": "secret",
      "credential_id": "role-id",
      "cache_ttl_secs": 60,
    })
  );
  assert_eq!(vault.namespace.as_deref(), Some("team-a"));
  assert_eq!(vault.kv_mount.as_deref(), Some("secret"));
  assert_eq!(vault.credential_id.as_deref(), Some("role-id"));
  assert_eq!(vault.cache_ttl_secs, 60);
  assert!(vault.auth_mount.is_none() && vault.role.is_none());
  assert!(vault.auth_endpoint.is_none() && vault.kms_id.is_none());

  // A field only a newer Cicada knows, as an upgrade would have
  // left it (a null inside it included, which is that version's to
  // interpret): this version reads the row past it.
  sqlx::query(
    "UPDATE providers SET config = config || $2 WHERE id = $1",
  )
  .bind(id_uuid(&vault.id).unwrap())
  .bind(json!({ "a_newer_field": { "keep": [1, 2], "unset": null } }))
  .execute(crate::db::pool())
  .await
  .unwrap();
  let read = provider::get_provider(&vault.id.0).await.unwrap();
  assert_eq!(read.namespace.as_deref(), Some("team-a"));

  // An update merges: it sets and clears the fields it names (an
  // empty string, or the clears), and leaves every other one as it
  // is stored, the newer field included. A cleared field is
  // removed, never stored as a null.
  let updated = update(
    UpdateProvider {
      kv_mount: Some(String::from("kv")),
      namespace: Some(String::new()),
      auth_mount: Some(String::from("auth/approle-2")),
      cache_ttl_secs: Some(30),
      ..blank(&vault.id)
    },
    ClearFields {
      credential_id: true,
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert_eq!(
    stored(&vault.id).await,
    json!({
      "kv_mount": "kv",
      "auth_mount": "auth/approle-2",
      "cache_ttl_secs": 30,
      "a_newer_field": { "keep": [1, 2], "unset": null },
    })
  );
  assert_eq!(updated.kv_mount.as_deref(), Some("kv"));
  assert_eq!(updated.auth_mount.as_deref(), Some("auth/approle-2"));
  assert!(updated.namespace.is_none());
  assert!(updated.credential_id.is_none());
  assert_eq!(updated.cache_ttl_secs, 30);
  // A change of a setting is a change of the provider.
  assert!(updated.updated_at > read.updated_at);

  // An update naming no setting leaves the object alone.
  let renamed = update(
    UpdateProvider {
      name: Some(String::from("cc-vault-renamed")),
      ..blank(&vault.id)
    },
    ClearFields::default(),
  )
  .await
  .unwrap();
  assert_eq!(renamed.name, "cc-vault-renamed");
  assert_eq!(renamed.kv_mount.as_deref(), Some("kv"));
  let kept = stored(&vault.id).await;
  assert_eq!(
    kept["a_newer_field"],
    json!({ "keep": [1, 2], "unset": null })
  );
  assert_eq!(kept["cache_ttl_secs"], json!(30));

  // Each setting stays on the kinds taking it, at the query layer
  // too (the handlers refuse it first, with their own message).
  refused(
    provider::create_provider(CreateProviderQuery {
      kms_id: Some(String::from("domain")),
      ..query("cc-vault-kms", ProviderKind::Vault)
    })
    .await,
    "'kms_id' does not apply to Vault providers",
  );
  refused(
    provider::create_provider(CreateProviderQuery {
      credential_id: Some(String::from("id")),
      token_path: None,
      ..query("cc-git-id", ProviderKind::Git)
    })
    .await,
    "'credential_id' does not apply to Git providers",
  );
  refused(
    update(
      UpdateProvider {
        auth_endpoint: Some(String::from(
          "https://keystone.example.com",
        )),
        ..blank(&vault.id)
      },
      ClearFields::default(),
    )
    .await,
    "'auth_endpoint' does not apply to Vault providers",
  );
  refused(
    update(
      UpdateProvider {
        federation_idp: Some(String::from("idp")),
        ..blank(&vault.id)
      },
      ClearFields::default(),
    )
    .await,
    "'federation_idp' does not apply to Vault providers",
  );
  // The Vault namespace and mounts keep their stored form.
  refused(
    update(
      UpdateProvider {
        namespace: Some(String::from("/team-a")),
        ..blank(&vault.id)
      },
      ClearFields::default(),
    )
    .await,
    "without surrounding slashes or whitespace",
  );
  refused(
    provider::create_provider(CreateProviderQuery {
      auth_mount: Some(String::from("approle")),
      ..query("cc-vault-mount", ProviderKind::Vault)
    })
    .await,
    "under its 'auth/' prefix",
  );
  // A ttl is never negative (nor past the i64 the column held).
  refused(
    provider::create_provider(CreateProviderQuery {
      cache_ttl_secs: -1,
      ..query("cc-vault-ttl", ProviderKind::Vault)
    })
    .await,
    "cache_ttl_secs",
  );
  refused(
    update(
      UpdateProvider {
        cache_ttl_secs: Some(i64::MAX as u64 + 1),
        ..blank(&vault.id)
      },
      ClearFields::default(),
    )
    .await,
    "cache_ttl_secs",
  );
  // Nothing of the refused writes landed.
  assert_eq!(stored(&vault.id).await, kept);

  // A row naming no config (a hand insert) reads the defaults: no
  // optional setting, the cache ttl at 120 seconds.
  let bare = new_id();
  sqlx::query(
    "INSERT INTO providers (id, name, kind, endpoint, token_path, \
    created_at, updated_at) VALUES ($1, 'cc-bare', 'Barbican', \
    'https://cc.example.com', '/run/secrets/cc', now(), now())",
  )
  .bind(bare)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let bare = ProviderId::from_u128(bare.as_u128());
  assert_eq!(stored(&bare).await, json!({}));
  let read = provider::get_provider(&bare.0).await.unwrap();
  assert_eq!(read.cache_ttl_secs, 120);
  assert!(read.auth_endpoint.is_none());
  assert!(read.credential_id.is_none());
  assert!(read.federation_idp.is_none());
  // Its first setting lands beside nothing.
  let updated = update(
    UpdateProvider {
      auth_endpoint: Some(String::from(
        "https://keystone.example.com",
      )),
      ..blank(&bare)
    },
    ClearFields::default(),
  )
  .await
  .unwrap();
  assert_eq!(
    updated.auth_endpoint.as_deref(),
    Some("https://keystone.example.com")
  );
  assert_eq!(
    stored(&bare).await,
    json!({ "auth_endpoint": "https://keystone.example.com" })
  );
  assert_eq!(updated.cache_ttl_secs, 120);

  // A null written by hand reads as an absent field, so the row
  // stays readable, and the next update of the field replaces it.
  sqlx::query(
    "UPDATE providers SET config = config || $2 WHERE id = $1",
  )
  .bind(id_uuid(&bare).unwrap())
  .bind(json!({ "cache_ttl_secs": null, "credential_id": null }))
  .execute(crate::db::pool())
  .await
  .unwrap();
  let read = provider::get_provider(&bare.0).await.unwrap();
  assert_eq!(read.cache_ttl_secs, 120);
  assert!(read.credential_id.is_none());
  let updated = update(
    UpdateProvider {
      cache_ttl_secs: Some(45),
      ..blank(&bare)
    },
    ClearFields {
      credential_id: true,
      ..Default::default()
    },
  )
  .await
  .unwrap();
  assert_eq!(updated.cache_ttl_secs, 45);
  assert_eq!(
    stored(&bare).await,
    json!({
      "auth_endpoint": "https://keystone.example.com",
      "cache_ttl_secs": 45,
    })
  );

  // Archived, then purged.
  for _ in 0..2 {
    for id in [&vault.id, &bare] {
      provider::delete_provider(id.0.clone()).await.unwrap();
    }
  }
}
