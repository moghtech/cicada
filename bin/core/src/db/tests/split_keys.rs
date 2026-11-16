//! Split keys: a master key split into shares held under other keys,
//! its parts (see `crate::encryption::split`). The parts are created
//! through the api (Memory and Database keys with real verification
//! blobs, loaded), and the suite purges every key and provider it
//! creates.

use cicada_client::{
  api::{
    read::{
      GetEncryptionKey, GetEncryptionKeyUsage, UnwrapKey, WrapKey,
    },
    write::*,
  },
  entities::{
    EncryptedData,
    capability::Capability,
    encryption_key::{
      EncryptionKeyCipher, EncryptionKeyId, EncryptionKeyKind,
    },
    provider::{ProviderId, ProviderKind},
    typeid::ResourceId,
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;
use uuid::Uuid;

use super::*;
use crate::{
  db::{
    query::encryption_key_part::{self as shares, NewShare},
    sql::{id_uuid, new_id},
  },
  encryption::{encryption_keys, is_not_initialized},
};

/// The associated data of the suite's own envelopes.
const AAD: &str = "split-keys-suite";

/// A create of `kind` over `parts`, nothing else set.
fn create(
  name: &str,
  kind: EncryptionKeyKind,
  parts: &[&EncryptionKeyId],
) -> CreateEncryptionKey {
  CreateEncryptionKey {
    name: String::from(name),
    kind,
    key: None,
    path: None,
    provider: None,
    key_id: None,
    parts: ids(parts),
    kms: false,
    default: false,
    app: false,
    cipher: None,
  }
}

/// The update splitting the key across `parts`, nothing else.
fn resplit(
  id: &EncryptionKeyId,
  parts: &[&EncryptionKeyId],
) -> UpdateEncryptionKey {
  UpdateEncryptionKey {
    parts: Some(ids(parts)),
    default: None,
    ..set_default_key(id, false)
  }
}

fn ids(keys: &[&EncryptionKeyId]) -> Vec<EncryptionKeyId> {
  keys.iter().map(|id| (*id).clone()).collect()
}

/// The ids as text, to compare.
fn strs(keys: &[EncryptionKeyId]) -> Vec<String> {
  keys.iter().map(|id| id.0.clone()).collect()
}

/// The error of a request that must be refused.
fn refused<T>(
  result: mogh_error::Result<T>,
  what: &str,
) -> mogh_error::Error {
  match result {
    Ok(_) => panic!("{what} must be refused"),
    Err(e) => e,
  }
}

/// A payload encrypted under the key.
async fn seal(key: &EncryptionKeyId) -> EncryptedData {
  crate::encryption::encrypt_data(
    &key.0,
    b"split payload",
    &String::from(AAD),
  )
  .await
  .unwrap()
}

/// Whether [seal]'s payload reads back under the key.
async fn opens(key: &EncryptionKeyId, data: &EncryptedData) -> bool {
  matches!(
    crate::encryption::decrypt_data(
      &key.0,
      data.clone(),
      &String::from(AAD),
    )
    .await,
    Ok(Some(plain)) if plain.as_slice() == b"split payload"
  )
}

/// Waits for the key to be loaded: the loads following an
/// Initialize run in the background.
async fn wait_loaded(id: &EncryptionKeyId) {
  for _ in 0..250 {
    if encryption_keys().contains(&id.0) {
      return;
    }
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
  }
  panic!("timed out waiting for '{}' to load", id.0);
}

/// The ids of the key's shares, in position order.
async fn share_ids(key: &EncryptionKeyId) -> Vec<Uuid> {
  shares::list_shares(key)
    .await
    .unwrap()
    .into_iter()
    .map(|share| share.id)
    .collect()
}

/// Replaces the key's shares below the api.
async fn put_shares(key: &EncryptionKeyId, new: &[NewShare]) {
  let mut tx = crate::db::pool().begin().await.unwrap();
  shares::replace_shares(&mut tx, id_uuid(key).unwrap(), new)
    .await
    .unwrap();
  tx.commit().await.unwrap();
}

/// The key's shares as they are stored, to put back later.
async fn stored_shares(key: &EncryptionKeyId) -> Vec<NewShare> {
  shares::list_shares(key)
    .await
    .unwrap()
    .into_iter()
    .map(|share| NewShare {
      id: share.id,
      encryption_key: share.encryption_key,
      envelope: share.envelope,
    })
    .collect()
}

/// Gives the app flag to `key` (none: no key), below the api: no app
/// secret moves.
async fn set_app_flag(key: Option<Uuid>) {
  sqlx::query(
    "UPDATE encryption_keys SET is_app = COALESCE(id = $1, FALSE) \
    WHERE is_app OR id = $1",
  )
  .bind(key)
  .execute(crate::db::pool())
  .await
  .unwrap();
}

/// Archives (when active) and purges the key.
async fn purge(id: &EncryptionKeyId) {
  let key = query::encryption_key::get_encryption_key(&id.0)
    .await
    .unwrap();
  if key.archived.is_none() {
    query::encryption_key::delete_encryption_key(id.0.clone())
      .await
      .unwrap();
  }
  query::encryption_key::delete_encryption_key(id.0.clone())
    .await
    .unwrap();
  encryption_keys().remove(&id.0);
}

/// Split keys nested over Memory keys, created through the api:
/// T = Split{S, X} and S = Split{P, Q}, as [T, S, P, Q, X].
async fn nested_split_keys(
  admin: &crate::api::write::WriteArgs,
  prefix: &str,
) -> [EncryptionKeyId; 5] {
  let memory = |name: &str| {
    create(
      &format!("{prefix}-{name}"),
      EncryptionKeyKind::Memory,
      &[],
    )
  };
  let p = memory("p").resolve(admin).await.unwrap().id;
  let q = memory("q").resolve(admin).await.unwrap().id;
  let x = memory("x").resolve(admin).await.unwrap().id;
  let s = create(
    &format!("{prefix}-s"),
    EncryptionKeyKind::Split,
    &[&p, &q],
  )
  .resolve(admin)
  .await
  .unwrap()
  .id;
  let t = create(
    &format!("{prefix}-t"),
    EncryptionKeyKind::Split,
    &[&s, &x],
  )
  .resolve(admin)
  .await
  .unwrap()
  .id;
  [t, s, p, q, x]
}

pub(super) async fn split_keys_suite() {
  let admin = admin_client("split-admin").await;
  let custodian = manager_client("split-custodian").await;
  let holder = custody_free_client("split-holder").await;
  let as_admin = || write_args(admin.clone());
  let read_as_admin = || read_args(admin.clone());

  // Parts: Memory keys (their material kept, to initialize them
  // again) and Database keys, which load by themselves.
  let memory =
    |name: &str| create(name, EncryptionKeyKind::Memory, &[]);
  let a = memory("split-part-a").resolve(&as_admin()).await.unwrap();
  let a_material = a.key.clone().unwrap();
  let b = memory("split-part-b").resolve(&as_admin()).await.unwrap();
  let b_material = b.key.clone().unwrap();
  let c = create("split-part-c", EncryptionKeyKind::Database, &[])
    .resolve(&as_admin())
    .await
    .unwrap();
  let d = create("split-part-d", EncryptionKeyKind::Database, &[])
    .resolve(&as_admin())
    .await
    .unwrap();

  // ==== CREATE ====

  // Refused before anything is written, each by its own rule (the
  // message says which). Nine distinct loaded parts: only the count
  // refuses them.
  let split_kind = EncryptionKeyKind::Split;
  let unknown = EncryptionKeyId::from_u128(Uuid::now_v7().as_u128());
  let mut many = Vec::new();
  for n in 0..5 {
    many.push(
      create(
        &format!("split-many-{n}"),
        EncryptionKeyKind::Database,
        &[],
      )
      .resolve(&as_admin())
      .await
      .unwrap(),
    );
  }
  let nine = [&a.id, &b.id, &c.id, &d.id]
    .into_iter()
    .chain(many.iter().map(|key| &key.id))
    .collect::<Vec<_>>();
  assert_eq!(nine.len(), 9);
  for (request, what, needle) in [
    (
      create("split-refused", split_kind, &[&a.id]),
      "one part",
      "takes 2 to 8 parts, not 1",
    ),
    (
      create("split-refused", split_kind, &nine),
      "nine parts",
      "takes 2 to 8 parts, not 9",
    ),
    (
      create("split-refused", split_kind, &[&a.id, &a.id]),
      "a part named twice",
      "is named twice",
    ),
    (
      create("split-refused", split_kind, &[&a.id, &unknown]),
      "an unknown part",
      "is not an encryption key",
    ),
    (
      create(
        "split-refused",
        EncryptionKeyKind::Memory,
        &[&a.id, &b.id],
      ),
      "parts on a Memory key",
      "'parts' only applies to Split kind keys",
    ),
    (
      CreateEncryptionKey {
        path: Some(String::from("split-refused.ec")),
        ..create("split-refused", split_kind, &[&a.id, &b.id])
      },
      "a path",
      "'path' only applies to",
    ),
    (
      CreateEncryptionKey {
        key_id: Some(String::from("remote")),
        ..create("split-refused", split_kind, &[&a.id, &b.id])
      },
      "a key_id",
      "'key_id' only applies to",
    ),
    (
      CreateEncryptionKey {
        provider: Some(ProviderId::from_u128(
          Uuid::now_v7().as_u128(),
        )),
        ..create("split-refused", split_kind, &[&a.id, &b.id])
      },
      "a provider",
      "'provider' only applies to External kind keys",
    ),
  ] {
    let e = refused(request.resolve(&as_admin()).await, what);
    assert_eq!(
      e.status,
      StatusCode::BAD_REQUEST,
      "{what}: {:#}",
      e.error
    );
    assert!(
      format!("{:#}", e.error).contains(needle),
      "{what}: {:#}",
      e.error
    );
  }
  // The documented maximum is accepted: eight distinct parts.
  let eight = create("split-eight", split_kind, &nine[..8])
    .resolve(&as_admin())
    .await
    .unwrap();
  assert_eq!(strs(&eight.parts), strs(&ids(&nine[..8])));
  assert_eq!(share_ids(&eight.id).await.len(), 8);
  purge(&eight.id).await;
  for key in &many {
    purge(&key.id).await;
  }
  // A part awaiting initialization cannot seal a share.
  encryption_keys().remove(&b.id.0);
  let e = refused(
    create("split-refused", split_kind, &[&a.id, &b.id])
      .resolve(&as_admin())
      .await,
    "an uninitialized part",
  );
  assert_eq!(e.status, StatusCode::CONFLICT, "{:#}", e.error);
  InitializeEncryptionKey {
    id: b.id.clone(),
    key: b_material.clone(),
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  // Every part needs attach.
  query::policy::create_policy(CreatePolicy {
    name: String::from("split-scoped"),
    enabled: true,
    groups: Some(vec![String::from("split-scoped")]),
    roles: None,
    capabilities: Some(vec![
      Capability::EncryptionKeyCreate,
      Capability::EncryptionKeyAttach,
      Capability::EncryptionKeyList,
      Capability::EncryptionKeyRead,
    ]),
    environments: None,
    filesystems: None,
    encryption_keys: scope(Some(vec![a.id.clone()])),
    providers: None,
    managed_groups: None,
  })
  .await
  .unwrap();
  let scoped = user_client(
    "split-scoped-user",
    false,
    vec![String::from("split-scoped")],
  )
  .await;
  let e = refused(
    create("split-refused", split_kind, &[&a.id, &b.id])
      .resolve(&write_args(scoped.clone()))
      .await,
    "a part without attach",
  );
  assert_eq!(e.status, StatusCode::FORBIDDEN, "{:#}", e.error);
  let left: i64 = sqlx::query_scalar(
    "SELECT COUNT(*) FROM encryption_keys WHERE name = 'split-refused'",
  )
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(left, 0);

  // Over two Memory parts. No key material is handed out, and the
  // row holds none: the shares rest under the parts.
  let split = create("split-key", split_kind, &[&a.id, &b.id])
    .resolve(&as_admin())
    .await
    .unwrap();
  assert_eq!(split.kind, EncryptionKeyKind::Split);
  assert!(
    split.key.is_none(),
    "a Split key's create hands out no key"
  );
  assert_eq!(strs(&split.parts), strs(&ids(&[&a.id, &b.id])));
  assert_eq!(split.part_names, ["split-part-a", "split-part-b"]);
  let stored = query::encryption_key::get_encryption_key(&split.id.0)
    .await
    .unwrap();
  assert!(stored.key.is_none() && stored.path.is_none());
  assert_eq!(strs(&stored.parts), strs(&ids(&[&a.id, &b.id])));
  assert_eq!(
    strs(
      &shares::list_shares(&split.id)
        .await
        .unwrap()
        .into_iter()
        .map(|share| share.encryption_key)
        .collect::<Vec<_>>()
    ),
    strs(&ids(&[&a.id, &b.id]))
  );
  // Data under it reads back, loaded and after a cold load (as after
  // a restart, its parts loaded): the shares combine to the key.
  let sealed = seal(&split.id).await;
  assert!(opens(&split.id, &sealed).await);
  assert!(encryption_keys().remove(&split.id.0));
  assert!(opens(&split.id, &sealed).await);
  let entity = GetEncryptionKey {
    id: split.id.clone(),
  }
  .resolve(&read_as_admin())
  .await
  .unwrap();
  assert_eq!(strs(&entity.parts), strs(&ids(&[&a.id, &b.id])));
  assert_eq!(entity.part_names, ["split-part-a", "split-part-b"]);
  assert_eq!(entity.initialized, Some(true));
  assert!(!entity.self_loading, "its parts are Memory keys");
  // Over parts loading by themselves, it loads by itself.
  let auto = create("split-auto", split_kind, &[&c.id, &d.id])
    .resolve(&as_admin())
    .await
    .unwrap();
  let auto_entity = GetEncryptionKey {
    id: auto.id.clone(),
  }
  .resolve(&read_as_admin())
  .await
  .unwrap();
  assert!(auto_entity.self_loading);
  // A provided key is accepted, and still not handed out.
  let combined = mogh_encryption::Key::generate();
  let combined_text = String::clone(&combined.to_base64url());
  let given = CreateEncryptionKey {
    key: Some(combined_text.clone()),
    ..create("split-given", split_kind, &[&a.id, &c.id])
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  assert!(given.key.is_none());
  let given_sealed = seal(&given.id).await;

  // ==== A PART AWAITING INITIALIZATION ====

  // Unloading a part unloads every loaded key loading through it.
  let out = UninitializeEncryptionKey { id: a.id.clone() }
    .resolve(&as_admin())
    .await
    .unwrap();
  assert!(out.removed);
  let mut dependents = out
    .dependents
    .iter()
    .map(|id| id.0.clone())
    .collect::<Vec<_>>();
  dependents.sort();
  let mut expected = vec![split.id.0.clone(), given.id.0.clone()];
  expected.sort();
  assert_eq!(dependents, expected);
  assert!(!encryption_keys().contains(&split.id.0));
  // The key then awaits its part: 409, and its data reads as absent.
  let e = encryption_keys()
    .get_or_insert(&split.id.0)
    .await
    .err()
    .unwrap();
  assert_eq!(e.status, StatusCode::CONFLICT, "{:#}", e.error);
  assert!(is_not_initialized(&e));
  assert!(format!("{:#}", e.error).contains("split-part-a"));
  assert!(
    crate::encryption::decrypt_data(
      &split.id.0,
      sealed.clone(),
      &String::from(AAD),
    )
    .await
    .unwrap()
    .is_none()
  );
  // The combined key (here provided at create) initializes a Split
  // key all the same; another key does not.
  let e = refused(
    InitializeEncryptionKey {
      id: given.id.clone(),
      key: b_material.clone(),
    }
    .resolve(&as_admin())
    .await,
    "the wrong combined key",
  );
  assert_eq!(e.status, StatusCode::BAD_REQUEST, "{:#}", e.error);
  InitializeEncryptionKey {
    id: given.id.clone(),
    key: combined_text.clone(),
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  assert!(opens(&given.id, &given_sealed).await);
  // Initializing the part loads the key right after.
  InitializeEncryptionKey {
    id: a.id.clone(),
    key: a_material.clone(),
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  wait_loaded(&split.id).await;
  assert!(opens(&split.id, &sealed).await);

  // A part failing for real wins over one awaiting initialization:
  // 503, never the 409 under which data reads as absent. The key is
  // written below the api, which only takes loaded parts.
  let vault = query::provider::create_provider(
    query::provider::CreateProviderQuery {
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      id: new_id(),
      name: String::from("split-unreachable"),
      kind: ProviderKind::Vault,
      endpoint: String::from("http://127.0.0.1:1"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
      token_path: Some(String::from(
        "/nonexistent/cicada/split-vault-token",
      )),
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
    },
  )
  .await
  .unwrap();
  let unreachable = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      kind: EncryptionKeyKind::External,
      path: None,
      key: Some(String::from("secret/cicada/split-unreachable")),
      provider: Some(id_uuid(&vault.id).unwrap()),
      ..disk_key_query("split-unreachable")
    },
  )
  .await
  .unwrap();
  let mixed =
    query::encryption_key::create_encryption_key_with_shares(
      query::encryption_key::CreateEncryptionKeyQuery {
        kind: EncryptionKeyKind::Split,
        path: None,
        ..disk_key_query("split-mixed")
      },
      &[
        NewShare {
          id: Uuid::now_v7(),
          encryption_key: b.id.clone(),
          envelope: encrypted_data("split-mixed-b"),
        },
        NewShare {
          id: Uuid::now_v7(),
          encryption_key: unreachable.id.clone(),
          envelope: encrypted_data("split-mixed-unreachable"),
        },
      ],
    )
    .await
    .unwrap();
  assert_eq!(
    strs(&mixed.parts),
    strs(&ids(&[&b.id, &unreachable.id]))
  );
  encryption_keys().remove(&b.id.0);
  let e = encryption_keys()
    .get_or_insert(&mixed.id.0)
    .await
    .err()
    .unwrap();
  let message = format!("{:#}", e.error);
  assert_eq!(e.status, StatusCode::SERVICE_UNAVAILABLE, "{message}");
  assert!(!is_not_initialized(&e), "{message}");
  assert!(message.contains("split-unreachable"), "{message}");
  assert!(message.contains("split-part-b"), "{message}");
  purge(&mixed.id).await;
  purge(&unreachable.id).await;
  query::provider::delete_provider(vault.id.0.clone())
    .await
    .unwrap();
  query::provider::delete_provider(vault.id.0.clone())
    .await
    .unwrap();
  InitializeEncryptionKey {
    id: b.id.clone(),
    key: b_material.clone(),
  }
  .resolve(&as_admin())
  .await
  .unwrap();

  // ==== THE SHARES ON THE DATABASE ====

  let original = stored_shares(&auto.id).await;
  let auto_sealed = seal(&auto.id).await;
  // A share copied onto another row no longer opens: its row id is
  // its associated data.
  let swapped = vec![
    NewShare {
      id: original[0].id,
      encryption_key: original[0].encryption_key.clone(),
      envelope: original[1].envelope.clone(),
    },
    NewShare {
      id: original[1].id,
      encryption_key: original[1].encryption_key.clone(),
      envelope: original[0].envelope.clone(),
    },
  ];
  put_shares(&auto.id, &swapped).await;
  assert!(encryption_keys().remove(&auto.id.0));
  let e = encryption_keys()
    .get_or_insert(&auto.id.0)
    .await
    .err()
    .unwrap();
  assert_eq!(
    e.status,
    StatusCode::SERVICE_UNAVAILABLE,
    "{:#}",
    e.error
  );
  // The shares of another master key open, but combine to a key
  // failing verification.
  let loaded = [
    (
      c.id.clone(),
      encryption_keys().get_or_insert(&c.id.0).await.unwrap(),
    ),
    (
      d.id.clone(),
      encryption_keys().get_or_insert(&d.id.0).await.unwrap(),
    ),
  ];
  let foreign = crate::encryption::seal_split_key(
    &mogh_encryption::Key::generate(),
    &loaded,
  )
  .unwrap();
  put_shares(&auto.id, &foreign).await;
  let e = encryption_keys()
    .get_or_insert(&auto.id.0)
    .await
    .err()
    .unwrap();
  assert_eq!(
    e.status,
    StatusCode::SERVICE_UNAVAILABLE,
    "{:#}",
    e.error
  );
  assert!(
    format!("{:#}", e.error).contains("failed verification"),
    "{:#}",
    e.error
  );
  // Its own shares back, it loads again.
  put_shares(&auto.id, &original).await;
  assert!(opens(&auto.id, &auto_sealed).await);

  // ==== CHANGING THE PARTS ====

  // A part of an active Split key is in use: no archive.
  let e = refused(
    DeleteEncryptionKey { id: b.id.clone() }
      .resolve(&as_admin())
      .await,
    "archiving a part",
  );
  assert_eq!(e.status, StatusCode::BAD_REQUEST, "{:#}", e.error);
  // The same parts in any order are no change.
  let before = share_ids(&split.id).await;
  resplit(&split.id, &[&b.id, &a.id])
    .resolve(&write_args(custodian.clone()))
    .await
    .unwrap();
  assert_eq!(share_ids(&split.id).await, before);
  // Custody: refused to a holder of everything else.
  let e_part =
    memory("split-part-e").resolve(&as_admin()).await.unwrap();
  let e_material = e_part.key.clone().unwrap();
  let e = refused(
    resplit(&split.id, &[&a.id, &e_part.id])
      .resolve(&write_args(holder.clone()))
      .await,
    "new parts without custody",
  );
  assert_eq!(e.status, StatusCode::FORBIDDEN, "{:#}", e.error);
  assert_eq!(share_ids(&split.id).await, before);
  // A custodian splits it across other parts: fresh shares of the
  // same master key, the data under it untouched.
  let updated = resplit(&split.id, &[&a.id, &e_part.id])
    .resolve(&write_args(custodian.clone()))
    .await
    .unwrap();
  assert_eq!(strs(&updated.parts), strs(&ids(&[&a.id, &e_part.id])));
  assert_eq!(updated.part_names, ["split-part-a", "split-part-e"]);
  let after = share_ids(&split.id).await;
  assert_eq!(after.len(), 2);
  assert!(after.iter().all(|id| !before.contains(id)));
  assert!(encryption_keys().remove(&split.id.0));
  assert!(opens(&split.id, &sealed).await);
  // No part anymore, so free to archive.
  DeleteEncryptionKey { id: b.id.clone() }
    .resolve(&as_admin())
    .await
    .unwrap();
  // The key must load: refused while a part awaits initialization.
  UninitializeEncryptionKey {
    id: e_part.id.clone(),
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  let e = refused(
    resplit(&split.id, &[&a.id, &c.id])
      .resolve(&write_args(custodian.clone()))
      .await,
    "new parts for an unloaded key",
  );
  assert_eq!(e.status, StatusCode::CONFLICT, "{:#}", e.error);
  InitializeEncryptionKey {
    id: e_part.id.clone(),
    key: e_material.clone(),
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  wait_loaded(&split.id).await;
  // No part may load through the key: neither the key itself nor a
  // key with it among its own parts.
  let outer = create("split-outer", split_kind, &[&split.id, &c.id])
    .resolve(&as_admin())
    .await
    .unwrap();
  for (part, what) in [
    (&split.id, "the key itself"),
    (&outer.id, "a key loading through it"),
  ] {
    let e = refused(
      resplit(&split.id, &[&a.id, part])
        .resolve(&write_args(custodian.clone()))
        .await,
      what,
    );
    assert_eq!(
      e.status,
      StatusCode::BAD_REQUEST,
      "{what}: {:#}",
      e.error
    );
  }
  assert_eq!(share_ids(&split.id).await, after);

  // ==== MOVING A PART'S SHARE ====

  let g = memory("split-part-g").resolve(&as_admin()).await.unwrap();
  for (to, what) in [
    (&a.id, "onto another part of the key"),
    (&outer.id, "onto a key loading through the key"),
  ] {
    let e = refused(
      RotateEncryptionKey {
        from: e_part.id.clone(),
        to: to.clone(),
      }
      .resolve(&as_admin())
      .await,
      what,
    );
    assert_eq!(
      e.status,
      StatusCode::BAD_REQUEST,
      "{what}: {:#}",
      e.error
    );
  }
  assert_eq!(share_ids(&split.id).await, after);
  // Moving the share changes the key's parts: custody of the Split
  // key, like a re-split. Nothing moves without it.
  let e = refused(
    RotateEncryptionKey {
      from: e_part.id.clone(),
      to: g.id.clone(),
    }
    .resolve(&write_args(holder.clone()))
    .await,
    "moving a part's share without custody of the Split key",
  );
  assert_eq!(e.status, StatusCode::FORBIDDEN, "{:#}", e.error);
  assert_eq!(share_ids(&split.id).await, after);
  // The write checks each share again: a share of a Split key the
  // caller holds no custody of stays, and fails the rotation.
  let e = crate::encryption::rotate_key_contents_checked(
    &e_part.id,
    &g.id,
    Vec::new(),
    true,
    |_| false,
  )
  .await
  .err()
  .unwrap();
  assert_eq!(e.status, StatusCode::FORBIDDEN, "{:#}", e.error);
  assert_eq!(
    query::encryption_key::get_encryption_key(&split.id.0)
      .await
      .unwrap()
      .parts[1]
      .0,
    e_part.id.0
  );
  let moved = RotateEncryptionKey {
    from: e_part.id.clone(),
    to: g.id.clone(),
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  assert_eq!(moved.split_keys, 1);
  let rotated =
    query::encryption_key::get_encryption_key(&split.id.0)
      .await
      .unwrap();
  assert_eq!(strs(&rotated.parts), strs(&ids(&[&a.id, &g.id])));
  // The same share, now under the new part.
  assert_eq!(share_ids(&split.id).await, after);
  assert!(encryption_keys().remove(&split.id.0));
  assert!(opens(&split.id, &sealed).await);
  DeleteEncryptionKey {
    id: e_part.id.clone(),
  }
  .resolve(&as_admin())
  .await
  .unwrap();

  // ==== A PART'S CIPHER CHANGE ====

  UpdateEncryptionKey {
    cipher: Some(EncryptionKeyCipher::Aes256Gcm),
    default: None,
    ..set_default_key(&g.id, false)
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  let (key_cipher, data_cipher): (Option<String>, Option<String>) =
    sqlx::query_as(
      "SELECT nonce_cipher(share_key_nonce), \
      nonce_cipher(share_data_nonce) FROM encryption_key_parts \
      WHERE encryption_key = $1",
    )
    .bind(id_uuid(&g.id).unwrap())
    .fetch_one(crate::db::pool())
    .await
    .unwrap();
  assert_eq!(key_cipher.as_deref(), Some("Aes256Gcm"));
  assert_eq!(data_cipher.as_deref(), Some("Aes256Gcm"));
  assert!(encryption_keys().remove(&split.id.0));
  assert!(opens(&split.id, &sealed).await);

  // ==== THE KMS FLAG ====

  set_kms_key(&split.id, true)
    .resolve(&as_admin())
    .await
    .unwrap();
  let plaintext = data_encoding::BASE64.encode(&[9u8; 32]);
  let blob = WrapKey {
    key: split.id.0.clone(),
    plaintext: plaintext.clone(),
    context: String::new(),
  }
  .resolve(&read_as_admin())
  .await
  .unwrap()
  .blob;
  let unwrapped = UnwrapKey {
    key: split.id.0.clone(),
    blob,
    context: String::new(),
  }
  .resolve(&read_as_admin())
  .await
  .unwrap();
  assert_eq!(unwrapped.plaintext, plaintext);
  // Unloading a part of a flagged key takes custody of the flagged
  // key, as unloading it directly does.
  let e = refused(
    UninitializeEncryptionKey { id: g.id.clone() }
      .resolve(&write_args(holder.clone()))
      .await,
    "unloading a part of a kms key without custody",
  );
  assert_eq!(e.status, StatusCode::FORBIDDEN, "{:#}", e.error);
  assert!(encryption_keys().contains(&split.id.0));
  set_kms_key(&split.id, false)
    .resolve(&as_admin())
    .await
    .unwrap();

  // ==== THE APP KEY'S PARTS ====

  // A part of the app key is on its load chain: changing the parts
  // or unloading one is an admin's. The flag is moved below the api,
  // so no app secret moves, and given back after.
  let previous: Option<Uuid> =
    sqlx::query_scalar("SELECT id FROM encryption_keys WHERE is_app")
      .fetch_optional(crate::db::pool())
      .await
      .unwrap();
  set_app_flag(Some(id_uuid(&auto.id).unwrap())).await;
  assert_eq!(
    query::encryption_key::login_secret_guard(&c.id)
      .await
      .unwrap(),
    Some(query::encryption_key::LoginSecretGuard::LoadChain(
      String::from("split-auto")
    ))
  );
  let e = refused(
    resplit(&auto.id, &[&c.id, &g.id])
      .resolve(&write_args(custodian.clone()))
      .await,
    "new parts for the app key",
  );
  assert_eq!(e.status, StatusCode::FORBIDDEN, "{:#}", e.error);
  let e = refused(
    UninitializeEncryptionKey { id: c.id.clone() }
      .resolve(&write_args(custodian.clone()))
      .await,
    "unloading a part of the app key",
  );
  assert_eq!(e.status, StatusCode::FORBIDDEN, "{:#}", e.error);
  set_app_flag(previous).await;

  // ==== DEPENDENTS NAMED TO THOSE LISTING THEM ====

  // The scoped user unloads part `a` (it may uninitialize it): both
  // keys over it are unloaded, and named to it only if it lists them.
  query::policy::create_policy(CreatePolicy {
    name: String::from("split-unloaders"),
    enabled: true,
    groups: Some(vec![String::from("split-unloaders")]),
    roles: None,
    capabilities: Some(vec![
      Capability::EncryptionKeyUninitialize,
      Capability::EncryptionKeyList,
    ]),
    environments: None,
    filesystems: None,
    encryption_keys: scope(Some(vec![a.id.clone()])),
    providers: None,
    managed_groups: None,
  })
  .await
  .unwrap();
  let unloader = user_client(
    "split-unloader",
    false,
    vec![String::from("split-unloaders")],
  )
  .await;
  assert!(encryption_keys().contains(&split.id.0));
  let out = UninitializeEncryptionKey { id: a.id.clone() }
    .resolve(&write_args(unloader))
    .await
    .unwrap();
  assert!(out.removed);
  assert!(out.dependents.is_empty(), "{:?}", strs(&out.dependents));
  assert!(!encryption_keys().contains(&split.id.0));
  InitializeEncryptionKey {
    id: a.id.clone(),
    key: a_material.clone(),
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  wait_loaded(&split.id).await;

  // ==== USAGE ====

  let usage = GetEncryptionKeyUsage { id: a.id.clone() }
    .resolve(&read_as_admin())
    .await
    .unwrap();
  assert!(usage.in_use);
  let mut users = usage
    .split_keys
    .iter()
    .map(|key| key.name.clone())
    .collect::<Vec<_>>();
  users.sort();
  assert_eq!(users, ["split-given", "split-key"]);
  // Narrowed to the keys the caller lists.
  let usage = GetEncryptionKeyUsage { id: a.id.clone() }
    .resolve(&read_args(scoped.clone()))
    .await
    .unwrap();
  assert!(usage.in_use);
  assert!(usage.split_keys.is_empty());

  // ==== ARCHIVE, RESTORE AND PURGE ====

  let h = memory("split-part-h").resolve(&as_admin()).await.unwrap();
  let lonely = create("split-lonely", split_kind, &[&h.id, &d.id])
    .resolve(&as_admin())
    .await
    .unwrap();
  // An archived Split key holds back its parts' purge, not their
  // archive.
  DeleteEncryptionKey {
    id: lonely.id.clone(),
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  DeleteEncryptionKey { id: h.id.clone() }
    .resolve(&as_admin())
    .await
    .unwrap();
  // The database refuses (RESTRICT), mapped to 400 by the write
  // dispatch, which a direct resolve skips.
  let e = refused(
    DeleteEncryptionKey { id: h.id.clone() }
      .resolve(&as_admin())
      .await
      .map_err(crate::db::sql::conflict_on_unique_violation),
    "purging a part of an archived Split key",
  );
  assert_eq!(e.status, StatusCode::BAD_REQUEST, "{:#}", e.error);
  assert!(
    format!("{:#}", e.error).contains("encryption_key_parts"),
    "{:#}",
    e.error
  );
  // A Split key's restore waits for its parts.
  let e = refused(
    RestoreEncryptionKey {
      id: lonely.id.clone(),
    }
    .resolve(&as_admin())
    .await,
    "restoring a Split key with an archived part",
  );
  assert_eq!(e.status, StatusCode::CONFLICT, "{:#}", e.error);
  RestoreEncryptionKey { id: h.id.clone() }
    .resolve(&as_admin())
    .await
    .unwrap();
  RestoreEncryptionKey {
    id: lonely.id.clone(),
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  // Purging the Split key takes its shares with it.
  for _ in 0..2 {
    DeleteEncryptionKey {
      id: lonely.id.clone(),
    }
    .resolve(&as_admin())
    .await
    .unwrap();
  }
  assert!(shares::list_shares(&lonely.id).await.unwrap().is_empty());
  for _ in 0..2 {
    DeleteEncryptionKey { id: h.id.clone() }
      .resolve(&as_admin())
      .await
      .unwrap();
  }

  // ==== IN ONE BATCH ====

  // A Split key archives along with its parts, and restores along
  // with them, in either order of the request.
  let i = memory("split-part-i").resolve(&as_admin()).await.unwrap();
  let j = memory("split-part-j").resolve(&as_admin()).await.unwrap();
  let pair = create("split-pair", split_kind, &[&i.id, &j.id])
    .resolve(&as_admin())
    .await
    .unwrap();
  let archived = BatchDeleteEncryptionKeys {
    ids: ids(&[&i.id, &pair.id, &j.id]),
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  assert_eq!(archived.len(), 3);
  assert!(archived.iter().all(|key| key.archived.is_some()));
  let restored = BatchRestoreEncryptionKeys {
    ids: ids(&[&pair.id, &i.id, &j.id]),
  }
  .resolve(&as_admin())
  .await
  .unwrap();
  // Answered in the request's order.
  assert_eq!(
    strs(
      &restored
        .iter()
        .map(|key| key.id.clone())
        .collect::<Vec<_>>()
    ),
    strs(&ids(&[&pair.id, &i.id, &j.id]))
  );
  assert!(restored.iter().all(|key| key.archived.is_none()));
  // And purges along with them: archived, then deleted for good.
  for _ in 0..2 {
    BatchDeleteEncryptionKeys {
      ids: ids(&[&j.id, &i.id, &pair.id]),
    }
    .resolve(&as_admin())
    .await
    .unwrap();
  }
  for key in [&pair.id, &i.id, &j.id] {
    assert!(
      query::encryption_key::get_encryption_key(&key.0)
        .await
        .is_err()
    );
  }

  // Nested Split keys likewise, at any depth of nesting and in any
  // order of the request: T = Split{S, X}, S = Split{P, Q}. The
  // archive takes T before S before S's parts (S's in-use check
  // would see T's share), the restore the other way round (T's
  // restore needs S active).
  let nest = nested_split_keys(&as_admin(), "split-nest").await;
  let [t, s, p, q, x] = &nest;
  let outer_first = ids(&[t, s, p, q, x]);
  let parts_first = ids(&[x, q, p, s, t]);
  for (archive, restore) in [
    (&outer_first, &outer_first),
    (&parts_first, &parts_first),
    (&outer_first, &parts_first),
    (&parts_first, &outer_first),
  ] {
    let archived = BatchDeleteEncryptionKeys {
      ids: archive.clone(),
    }
    .resolve(&as_admin())
    .await
    .unwrap();
    assert_eq!(archived.len(), 5);
    assert!(archived.iter().all(|key| key.archived.is_some()));
    let restored = BatchRestoreEncryptionKeys {
      ids: restore.clone(),
    }
    .resolve(&as_admin())
    .await
    .unwrap();
    assert_eq!(
      strs(
        &restored
          .iter()
          .map(|key| key.id.clone())
          .collect::<Vec<_>>()
      ),
      strs(restore)
    );
    assert!(restored.iter().all(|key| key.archived.is_none()));
  }
  // And purges with them in one batch, in either order of the
  // request: T (its shares, the one under S among them, on which the
  // database restricts S's delete) goes before S, whatever the order
  // the database meets the rows in. T's row is rewritten after the
  // archive, which put a single DELETE over T and S onto S's row
  // first: the RESTRICT check then failed the purge.
  let other = nested_split_keys(&as_admin(), "split-nest-2").await;
  let [t2, s2, p2, q2, x2] = &other;
  for (keys, request) in
    [(&nest, &outer_first), (&other, &ids(&[x2, q2, p2, s2, t2]))]
  {
    let delete = || async {
      BatchDeleteEncryptionKeys {
        ids: request.clone(),
      }
      .resolve(&as_admin())
      .await
      .map_err(crate::db::sql::conflict_on_unique_violation)
      .unwrap()
    };
    delete().await;
    sqlx::query(
      "UPDATE encryption_keys SET name = name WHERE id = $1",
    )
    .bind(id_uuid(&keys[0]).unwrap())
    .execute(crate::db::pool())
    .await
    .unwrap();
    delete().await;
    for key in keys {
      assert!(
        query::encryption_key::get_encryption_key(&key.0)
          .await
          .is_err()
      );
    }
  }

  // ==== CLEAN UP ====

  // The Split keys first: their shares hold back their parts' purge.
  for key in [&outer.id, &split.id, &given.id, &auto.id] {
    purge(key).await;
  }
  for key in [&a.id, &b.id, &c.id, &d.id, &e_part.id, &g.id] {
    purge(key).await;
  }
}

/// A ladder of nested Split keys sharing their parts, written below
/// the api: K(i) = Split{K(i-1), M(i)} and M(i) = Split{K(i-1), D(i)}
/// over Disk keys. Each level adds three keys and doubles the load
/// paths from the top: 121 keys and 2^40 paths at 40 levels. The
/// load chain walks each key once, so the chain, the pre-check
/// walks, the self-loading check of every key, and the loop trigger
/// stay well under a second; walking the paths did not end. A loop
/// written past the trigger (a corrupt row) still makes the keys
/// loading through it not self-loading, and every walk still ends.
/// Purges its rows.
pub(super) async fn split_key_ladder_suite() {
  use std::time::{Duration, Instant};

  const LEVELS: usize = 40;
  let fast = Duration::from_secs(1);
  let pool = crate::db::pool();

  async fn insert_key(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    name: String,
    kind: &str,
  ) -> Uuid {
    let id = new_id();
    sqlx::query(
      "INSERT INTO encryption_keys (id, name, kind, verification, \
      verification_encrypted, verification_nonce, created_at, \
      updated_at) VALUES ($1, $2, $3, 'v', 'v', 'v', now(), now())",
    )
    .bind(id)
    .bind(name)
    .bind(kind)
    .execute(&mut **tx)
    .await
    .unwrap();
    id
  }
  async fn insert_part(
    executor: impl sqlx::PgExecutor<'_>,
    split: Uuid,
    position: i16,
    part: Uuid,
  ) -> Result<(), sqlx::Error> {
    sqlx::query(
      "INSERT INTO encryption_key_parts (id, split_key, position, \
      encryption_key, share_key, share_key_nonce, share_data, \
      share_data_nonce) VALUES ($1, $2, $3, $4, 'k', 'n', 'd', 'dn')",
    )
    .bind(new_id())
    .bind(split)
    .bind(position)
    .bind(part)
    .execute(executor)
    .await
    .map(|_| ())
  }

  // Built in one transaction, each share insert running the loop
  // trigger over the chain below it. The statement timeout stops a
  // walk that grows with the paths.
  let start = Instant::now();
  let mut tx = pool.begin().await.unwrap();
  sqlx::query("SET LOCAL statement_timeout = '10s'")
    .execute(&mut *tx)
    .await
    .unwrap();
  let bottom =
    insert_key(&mut tx, String::from("ladder-k0"), "Disk").await;
  let mut ids = vec![bottom];
  let mut below = bottom;
  let mut m1 = None;
  for level in 1..=LEVELS {
    let d =
      insert_key(&mut tx, format!("ladder-d{level}"), "Disk").await;
    let m =
      insert_key(&mut tx, format!("ladder-m{level}"), "Split").await;
    let k =
      insert_key(&mut tx, format!("ladder-k{level}"), "Split").await;
    for (split, position, part) in
      [(m, 0, below), (m, 1, d), (k, 0, below), (k, 1, m)]
    {
      insert_part(&mut *tx, split, position, part)
        .await
        .unwrap_or_else(|e| panic!("level {level}: {e}"));
    }
    m1.get_or_insert(m);
    ids.extend([d, m, k]);
    below = k;
  }
  tx.commit().await.unwrap();
  let (top, m1) = (below, m1.unwrap());
  assert_eq!(ids.len(), 3 * LEVELS + 1);
  assert!(start.elapsed() < 10 * fast, "{:?}", start.elapsed());
  let top_id = EncryptionKeyId::from_u128(top.as_u128());
  let bottom_id = EncryptionKeyId::from_u128(bottom.as_u128());

  // The chain of the top key lists every key of the ladder, once.
  let start = Instant::now();
  let mut chain = sqlx::query_scalar::<_, Uuid>(
    "SELECT key_id FROM encryption_key_chain($1)",
  )
  .bind(top)
  .fetch_all(pool)
  .await
  .unwrap();
  assert!(start.elapsed() < fast, "{:?}", start.elapsed());
  chain.sort();
  let mut expected = ids.clone();
  expected.sort();
  assert_eq!(chain, expected);

  // The handlers' pre-check walks.
  let start = Instant::now();
  assert_eq!(
    shares::key_chain_reaches_key(&top_id, &[bottom])
      .await
      .unwrap()
      .as_deref(),
    Some("ladder-k0")
  );
  assert_eq!(
    shares::key_chain_reaches_key(&bottom_id, &[top])
      .await
      .unwrap(),
    None
  );
  assert!(start.elapsed() < fast, "{:?}", start.elapsed());

  // Every key loads by itself: Disk keys at the bottom of each
  // chain, no loop. One query for all, as a listing runs it.
  let all = ids
    .iter()
    .map(|id| EncryptionKeyId::from_u128(id.as_u128()))
    .collect::<Vec<_>>();
  let start = Instant::now();
  let self_loading =
    query::encryption_key::self_loading_encryption_keys(&all)
      .await
      .unwrap();
  assert!(start.elapsed() < fast, "{:?}", start.elapsed());
  assert_eq!(self_loading.len(), ids.len());

  // The trigger refuses the share closing a loop from the first
  // level back to the top, naming the Split key of the write.
  let start = Instant::now();
  let mut tx = pool.begin().await.unwrap();
  sqlx::query("SET LOCAL statement_timeout = '10s'")
    .execute(&mut *tx)
    .await
    .unwrap();
  let err = insert_part(&mut *tx, m1, 2, top).await.unwrap_err();
  tx.rollback().await.unwrap();
  assert!(start.elapsed() < fast, "{:?}", start.elapsed());
  let db = err.as_database_error().expect("a database error");
  assert_eq!(db.code().as_deref(), Some("23514"), "{err}");
  assert_eq!(db.constraint(), Some("encryption_key_chain_acyclic"));
  assert!(
    db.message()
      .contains("Encryption key 'ladder-m1' would load"),
    "{err}"
  );

  // The same share written past the trigger, as a corrupt row: the
  // walks end, and only the keys below the loop load by themselves.
  let mut tx = pool.begin().await.unwrap();
  sqlx::query("SET LOCAL session_replication_role = replica")
    .execute(&mut *tx)
    .await
    .unwrap();
  insert_part(&mut *tx, m1, 2, top).await.unwrap();
  tx.commit().await.unwrap();
  let mut tx = pool.begin().await.unwrap();
  sqlx::query("SET LOCAL statement_timeout = '30s'")
    .execute(&mut *tx)
    .await
    .unwrap();
  let chain = sqlx::query_scalar::<_, i64>(
    "SELECT count(*) FROM encryption_key_chain($1)",
  )
  .bind(m1)
  .fetch_one(&mut *tx)
  .await
  .unwrap();
  assert_eq!(chain, ids.len() as i64);
  let mut loading = sqlx::query_scalar::<_, String>(
    "SELECT name FROM encryption_keys \
    WHERE id = ANY($1) AND encryption_key_self_loading(id)",
  )
  .bind(&ids)
  .fetch_all(&mut *tx)
  .await
  .unwrap();
  tx.commit().await.unwrap();
  loading.sort();
  let mut leaves = std::iter::once(String::from("ladder-k0"))
    .chain((1..=LEVELS).map(|level| format!("ladder-d{level}")))
    .collect::<Vec<_>>();
  leaves.sort();
  assert_eq!(loading, leaves);

  // Clean up: the shares first, which hold back their parts.
  sqlx::query(
    "DELETE FROM encryption_key_parts WHERE split_key = ANY($1)",
  )
  .bind(&ids)
  .execute(pool)
  .await
  .unwrap();
  sqlx::query("DELETE FROM encryption_keys WHERE id = ANY($1)")
    .bind(&ids)
    .execute(pool)
    .await
    .unwrap();
}
