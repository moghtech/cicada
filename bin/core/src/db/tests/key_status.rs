//! How a key that is not usable answers, wherever it is loaded:
//! the one mapping of `usable_encryption_key`.

use axum::http::StatusCode;
use cicada_client::{
  api::{
    read::WrapKey,
    write::{
      CreateEnvironment, CreateSecret, RotateCheckpointEnvelopeKey,
      RotateSecretEnvelopeKey, UpdateCheckpointEncryptionKey,
    },
  },
  entities::{
    checkpoint::CheckpointTarget,
    encryption_key::{EncryptionKeyId, EncryptionKeyKind},
    provider::ProviderKind,
  },
};
use mogh_resolver::Resolve as _;

use super::*;

/// Every path loading a key answers a load failure with the
/// shared key-usable statuses: 409 for a key awaiting
/// initialization, 503 for one whose KMS cannot be reached, 400
/// for a key that does not exist. The checkpoint key move, the
/// envelope rotations, a decrypt (its failure cache included) and
/// the kms api answered 500 (or 404) instead.
pub(super) async fn key_status_suite() {
  let admin_client = user_client("ks-admin", true, Vec::new()).await;
  let admin = write_args(admin_client.clone());

  let usable = seeded_memory_key("ks-usable", 151).await;
  let cold = seeded_memory_key("ks-cold", 152).await;
  // An External key (holding the kms flag) whose KMS cannot be
  // reached: nothing listens on its provider's endpoint.
  let closed = {
    let listener =
      std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
  };
  let token = std::env::temp_dir().join(format!(
    "cicada-test-{}-ks-token",
    crate::db::sql::new_id()
  ));
  std::fs::write(&token, "test-token").unwrap();
  let provider = query::provider::create_provider(
    query::provider::CreateProviderQuery {
      cache_ttl_secs: 120,
      poll_interval_secs: 300,
      id: crate::db::sql::new_id(),
      name: String::from("ks-unreachable"),
      kind: ProviderKind::Vault,
      endpoint: format!("http://127.0.0.1:{closed}"),
      auth_endpoint: None,
      kms_id: None,
      credential_id: None,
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
    },
  )
  .await
  .unwrap();
  let unreachable = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      kind: EncryptionKeyKind::External,
      path: None,
      key: Some(String::from("secret/cicada/ks-unreachable")),
      provider: Some(crate::db::sql::id_uuid(&provider.id).unwrap()),
      kms: true,
      ..disk_key_query("ks-unreachable")
    },
  )
  .await
  .unwrap();
  let unknown =
    EncryptionKeyId::from_u128(crate::db::sql::new_id().as_u128());

  // A secret (and its checkpoint) under each seeded key.
  let secret_under = async |key: &EncryptionKeyId, name: &str| {
    let env =
      query::environment::create_environment(CreateEnvironment {
        checkpoint_retention: None,
        parent: None,
        name: format!("{name}-env"),
        description: String::new(),
        encryption_key: Some(key.clone()),
      })
      .await
      .unwrap();
    let secret = CreateSecret {
      checkpoint_retention: None,
      name: name.to_uppercase().replace('-', "_"),
      environment: env.id.clone(),
      description: String::new(),
      data: Some(String::from("value")),
      checkpoint_name: None,
      checkpoint_description: None,
    }
    .resolve(&admin)
    .await
    .unwrap();
    let checkpoint = query::checkpoint::list_checkpoint_records(
      CheckpointTarget::Secret(secret.id.clone()),
    )
    .await
    .unwrap()
    .remove(0);
    (env, secret, checkpoint)
  };
  let (usable_env, _, usable_checkpoint) =
    secret_under(&usable.id, "ks-usable").await;
  let (cold_env, cold_secret, cold_checkpoint) =
    secret_under(&cold.id, "ks-cold").await;
  // From here on the cold key awaits initialization, as after a
  // restart.
  crate::encryption::encryption_keys().remove(&cold.id.0);

  let refused = |result: mogh_error::Result<_>,
                 status: StatusCode,
                 what: &str| {
    let Err(err) = result.map(|_: ()| ()) else {
      panic!("{what} must be refused");
    };
    assert_eq!(err.status, status, "{what}: {:#}", err.error);
  };

  // ==== a checkpoint moved onto a key that is not usable ====
  for (label, key, status) in [
    ("cold", &cold.id, StatusCode::CONFLICT),
    (
      "unreachable",
      &unreachable.id,
      StatusCode::SERVICE_UNAVAILABLE,
    ),
    ("unknown", &unknown, StatusCode::BAD_REQUEST),
  ] {
    refused(
      UpdateCheckpointEncryptionKey {
        id: usable_checkpoint.id.clone(),
        encryption_key: key.clone(),
      }
      .resolve(&admin)
      .await
      .map(|_| ()),
      status,
      &format!("UpdateCheckpointEncryptionKey onto the {label} key"),
    );
  }
  // Nothing moved.
  assert_eq!(
    query::checkpoint::get_checkpoint(&usable_checkpoint.id.0)
      .await
      .unwrap()
      .encryption_key
      .0,
    usable.id.0
  );

  // ==== a fresh envelope under a key awaiting initialization ====
  refused(
    RotateCheckpointEnvelopeKey {
      id: cold_checkpoint.id.clone(),
    }
    .resolve(&admin)
    .await
    .map(|_| ()),
    StatusCode::CONFLICT,
    "RotateCheckpointEnvelopeKey under the cold key",
  );
  refused(
    RotateSecretEnvelopeKey {
      id: cold_secret.id.clone(),
    }
    .resolve(&admin)
    .await
    .map(|_| ()),
    StatusCode::CONFLICT,
    "RotateSecretEnvelopeKey under the cold key",
  );

  // ==== a decrypt under a key whose KMS is unreachable ====
  // The second answer comes from the failure cache, which keeps
  // the status too.
  for attempt in ["first", "cached"] {
    refused(
      crate::encryption::decrypt_data(
        &unreachable.id.0,
        encrypted_data("ks"),
        &String::from("ks"),
      )
      .await
      .map(|_| ()),
      StatusCode::SERVICE_UNAVAILABLE,
      &format!("a decrypt under the unreachable key ({attempt})"),
    );
  }

  // ==== the kms api ====
  refused(
    WrapKey {
      key: unreachable.id.0.clone(),
      plaintext: data_encoding::BASE64.encode(&[7u8; 32]),
      context: String::new(),
    }
    .resolve(&read_args(admin_client))
    .await
    .map(|_| ()),
    StatusCode::SERVICE_UNAVAILABLE,
    "WrapKey under the unreachable key",
  );

  // Purged again: the environments with their secrets and
  // checkpoints, then the keys and the provider.
  purge_env(&usable_env.id).await;
  purge_env(&cold_env.id).await;
  for key in [&usable.id, &cold.id, &unreachable.id] {
    purge_key(key).await;
  }
  query::provider::delete_provider(provider.id.0.clone())
    .await
    .unwrap();
  query::provider::delete_provider(provider.id.0.clone())
    .await
    .unwrap();
  let _ = std::fs::remove_file(&token);
}
