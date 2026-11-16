use cicada_client::{
  api::{
    read::{GetEncryptionKey, GetEncryptionKeyUsage},
    write::{
      CreateFilesystem, CreateNode, CreateSecret,
      UpdateEncryptionKey, UpdateEnvironment, UpdateSecretData,
    },
  },
  entities::{
    encryption_key::{
      EncryptionKeyCipher, EncryptionKeyId, EncryptionKeyKind,
      EncryptionKeyRecord,
    },
    login_provider::LoginProviderId,
    provider::{ProviderId, ProviderKind},
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;
use sqlx::Row as _;
use uuid::Uuid;

use super::*;
use crate::db::payload::{payload_bytes, payload_text};
use crate::db::query::provider as sp;

/// A Memory key using `cipher`, seeded into the process key map
/// like [seeded_memory_key], but with a real verification blob of its
/// material (`byte` repeated): a cipher conversion checks the loaded
/// key against it before anything else.
async fn seeded_key_with_cipher(
  name: &str,
  byte: u8,
  cipher: EncryptionKeyCipher,
) -> EncryptionKeyRecord {
  let (verification, encrypted) =
    crate::encryption::new_verification(
      &mogh_encryption::Key::from_bytes(&mut [byte; 32]),
      cipher,
    )
    .unwrap();
  let key = query::encryption_key::create_encryption_key(
    query::encryption_key::CreateEncryptionKeyQuery {
      kms: false,
      name: String::from(name),
      kind: EncryptionKeyKind::Memory,
      key: None,
      path: None,
      provider: None,
      key_id: None,
      verification,
      verification_encrypted: encrypted.data,
      verification_nonce: encrypted.nonce,
      cipher,
      default: false,
      app: false,
    },
  )
  .await
  .unwrap();
  crate::encryption::encryption_keys()
    .insert(
      &key.id.0,
      mogh_encryption::Key::from_bytes(&mut [byte; 32]),
      cipher,
    )
    .unwrap();
  key
}

/// A row holding an envelope, as the suite reads it back: its table,
/// the prefix of its envelope's columns, its id (None: the supporter
/// key's single row), the associated data and the plaintext it was
/// written with, and whether its `updated_at` must hold through a
/// conversion (the users' and the supporter key's tables bump on
/// every envelope change, rewraps included).
struct Held {
  label: &'static str,
  table: &'static str,
  prefix: &'static str,
  id: Option<Uuid>,
  associated_data: String,
  plaintext: String,
  keeps_stamp: bool,
}

impl Held {
  /// The stored envelope and the row's stamp.
  async fn read(
    &self,
  ) -> (EncryptedData, chrono::DateTime<chrono::Utc>) {
    let (table, prefix) = (self.table, self.prefix);
    let filter = if self.id.is_some() {
      "id = $1"
    } else {
      "id = 1"
    };
    let mut query = sqlx::query(sqlx::AssertSqlSafe(format!(
      "SELECT {prefix}_key AS key, {prefix}_key_nonce AS key_nonce, \
      {prefix}_data AS data, {prefix}_data_nonce AS data_nonce, \
      updated_at FROM {table} WHERE {filter}"
    )));
    if let Some(id) = self.id {
      query = query.bind(id);
    }
    let row = query.fetch_one(crate::db::pool()).await.unwrap();
    let data_nonce: String = row.get("data_nonce");
    // The content tables keep the ciphertext as bytes.
    let data = if matches!(table, "nodes" | "secrets" | "checkpoints")
    {
      payload_text(row.get::<&[u8], _>("data"), &data_nonce).unwrap()
    } else {
      row.get("data")
    };
    (
      EncryptedData {
        key: row.get("key"),
        key_nonce: row.get("key_nonce"),
        data,
        data_nonce,
      },
      row.get("updated_at"),
    )
  }

  /// Asserts both layers are on `cipher` (the format markers and the
  /// nonce lengths), and the envelope still decrypts to what was
  /// written, under `key`.
  async fn assert_on(&self, key: &EncryptionKeyId, cipher: &str) {
    let (data, _) = self.read().await;
    let (marker, nonce) = match cipher {
      "Aes256Gcm" => ("$aes256gcm$", 16),
      _ => ("$xchacha20poly1305$", 32),
    };
    let label = self.label;
    assert!(
      data.key.starts_with(marker),
      "{label}: key half on {cipher}"
    );
    assert!(
      data.data.starts_with(marker),
      "{label}: data on {cipher}"
    );
    assert_eq!(data.key_nonce.len(), nonce, "{label}: key nonce");
    assert_eq!(data.data_nonce.len(), nonce, "{label}: data nonce");
    let plain = crate::encryption::decrypt_string(
      &key.0,
      data,
      &self.associated_data,
    )
    .await
    .unwrap();
    assert_eq!(
      plain.as_deref().map(String::as_str),
      Some(self.plaintext.as_str()),
      "{label}: decrypts to what was written"
    );
  }
}

/// Whether the key's re-encryption is unfinished.
async fn cipher_pending(key: &EncryptionKeyId) -> bool {
  sqlx::query_scalar(
    "SELECT cipher_pending FROM encryption_keys WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(key).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap()
}

/// Asserts the key's verification blob is encrypted with `cipher`
/// (its format marker and nonce), and still verifies the key's
/// material (`byte` repeated): what every load of the key checks.
async fn assert_verification_on(
  key: &EncryptionKeyId,
  byte: u8,
  cipher: &str,
) {
  let record = query::encryption_key::get_encryption_key(&key.0)
    .await
    .unwrap();
  let (marker, nonce) = match cipher {
    "Aes256Gcm" => ("$aes256gcm$", 16),
    _ => ("$xchacha20poly1305$", 32),
  };
  assert!(
    record.verification_encrypted.starts_with(marker),
    "verification blob on {cipher}"
  );
  assert_eq!(record.verification_nonce.len(), nonce);
  crate::encryption::verify_master_key(
    &record.verification,
    record.verification_encrypted,
    record.verification_nonce,
    &mogh_encryption::Key::from_bytes(&mut [byte; 32]),
  )
  .expect("the verification blob verifies the key");
}

/// Changing a key's cipher (UpdateEncryptionKey with `cipher`)
/// re-encrypts everything under the key with it, both layers of
/// every envelope (secrets, files, checkpoints, a provider
/// credential, a login provider client secret, a user's TOTP secret,
/// the supporter key), a page at a time. The contents stay what they
/// were, and so do the rows' `updated_at` and the environment's
/// fingerprint. An envelope whose data is on the new cipher already
/// (moved onto the key from one using it) only has its data key
/// rewrapped. The key must be usable first (409 otherwise, nothing
/// saved). A row that fails keeps its previous cipher: the call
/// errors with the remainder, the key counts it
/// (`unconverted_items`), and sending the cipher again converts it.
/// Sent again with nothing unfinished, the key's own cipher is a
/// no-op (no load of the key, data moved onto it left as is until
/// the next change converts it). The key's verification blob is
/// converted first, checked against the loaded key before and
/// after: a key not matching its blob stops the run before any data.
/// The conversion's setting ends with its own statements, so later
/// content writes bump as usual.
pub(super) async fn cipher_conversion_suite() {
  let admin = user_client("cc-admin", true, Vec::new()).await;
  let args = write_args(admin.clone());
  let rargs = read_args(admin.clone());
  let k = seeded_key_with_cipher(
    "cc-k",
    81,
    EncryptionKeyCipher::XChaCha20Poly1305,
  )
  .await;
  let aes = seeded_key_with_cipher(
    "cc-aes",
    82,
    EncryptionKeyCipher::Aes256Gcm,
  )
  .await;
  let other = seeded_key_with_cipher(
    "cc-other",
    83,
    EncryptionKeyCipher::XChaCha20Poly1305,
  )
  .await;
  // A few rows walk several pages.
  crate::encryption::set_test_page_size(2);

  // ==== fixtures under k (XChaCha20-Poly1305) ====

  let env = CreateEnvironment {
    checkpoint_retention: None,
    name: String::from("cc-env"),
    parent: None,
    description: String::new(),
    encryption_key: Some(k.id.clone()),
  }
  .resolve(&args)
  .await
  .unwrap();
  let create_secret =
    async |env: &EnvironmentId, name: &str, value: &str| {
      CreateSecret {
        checkpoint_retention: None,
        name: String::from(name),
        environment: env.clone(),
        description: String::new(),
        data: Some(String::from(value)),
        checkpoint_name: None,
        checkpoint_description: None,
      }
      .resolve(&args)
      .await
      .unwrap()
    };
  let secret = create_secret(&env.id, "CC_SECRET", "cc-v1").await;
  UpdateSecretData {
    id: secret.id.clone(),
    data: String::from("cc-v2"),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  let second = create_secret(&env.id, "CC_SECOND", "cc-second").await;
  let fs = CreateFilesystem {
    encryption_key: Some(k.id.clone()),
    ..filesystem_body("cc-fs")
  }
  .resolve(&args)
  .await
  .unwrap();
  let file = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("cc.txt"),
    kind: NodeKind::File,
    data: Some(String::from("cc-file")),
    checkpoint: Some(true),
    ..Default::default()
  }
  .resolve(&args)
  .await
  .unwrap();

  // A secret written under the AES key, then moved onto k with its
  // environment: the environment-wide rotation rewraps its data key
  // with k's cipher, the data stays AES.
  let env_aes = CreateEnvironment {
    checkpoint_retention: None,
    name: String::from("cc-env-aes"),
    parent: None,
    description: String::new(),
    encryption_key: Some(aes.id.clone()),
  }
  .resolve(&args)
  .await
  .unwrap();
  let moved_in =
    create_secret(&env_aes.id, "CC_MOVED", "cc-moved").await;
  UpdateEnvironment {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    id: env_aes.id.clone(),
    name: None,
    parent: None,
    description: None,
    encryption_key: Some(k.id.clone()),
  }
  .resolve(&args)
  .await
  .unwrap();

  // A provider credential bootstrapped by k (a secret provider: its
  // updated_at goes into the fingerprints of the environments mapped
  // through it).
  let provider_uuid = crate::db::sql::new_id();
  let provider_id = ProviderId::from_u128(provider_uuid.as_u128());
  let provider = sp::create_provider(sp::CreateProviderQuery {
    kms_id: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: 300,
    id: provider_uuid,
    name: String::from("cc-provider"),
    kind: ProviderKind::Vault,
    endpoint: String::from("https://vault.cc.invalid"),
    auth_endpoint: None,
    credential_id: None,
    token_path: None,
    encryption_key: Some(crate::db::sql::id_uuid(&k.id).unwrap()),
    credential: Some(
      crate::encryption::encrypt_data(
        &k.id.0,
        b"cc-credential",
        &provider_id.0,
      )
      .await
      .unwrap(),
    ),
    cache_ttl_secs: 60,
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

  // A login provider client secret under k: stored straight onto a
  // provider created without one (sealing a new one takes the app
  // key).
  let login_provider = {
    use mogh_auth_client::config::{
      ExternalLoginProvider, ExternalLoginProviderConfig, OidcConfig,
      TokenExchangeConfig,
    };
    crate::auth::login_provider::create_provider(
      ExternalLoginProvider {
        id: String::from("ccOidc0000000001"),
        name: String::from("CC OIDC"),
        slug: String::from("cc-oidc"),
        registration_disabled: false,
        token_exchange: TokenExchangeConfig::default(),
        config: ExternalLoginProviderConfig::Oidc(OidcConfig {
          enabled: true,
          provider: String::from("https://idp.cc.invalid"),
          client_id: String::from("cc-client"),
          ..Default::default()
        }),
      },
    )
    .await
    .unwrap()
  };
  let login_uuid =
    crate::db::sql::id_uuid(&login_provider.id).unwrap();
  query::credential::ProviderTable::Login
    .store_credential(
      crate::db::pool(),
      login_uuid,
      &k.id,
      crate::encryption::encrypt_data(
        &k.id.0,
        b"cc-client-secret",
        &LoginProviderId::from_u128(login_uuid.as_u128()).0,
      )
      .await
      .unwrap(),
      "",
      None,
    )
    .await
    .unwrap();

  // A user's TOTP secret under k.
  let totp_user = user_client("cc-totp", false, Vec::new())
    .await
    .into_user()
    .unwrap();
  query::user::update_user_totp(
    &totp_user.id.0,
    Some((
      &k.id,
      crate::encryption::encrypt_data(
        &k.id.0,
        b"cc-totp-secret",
        &totp_user.id.0,
      )
      .await
      .unwrap(),
    )),
    Vec::new(),
  )
  .await
  .unwrap();

  // The supporter key, when no other suite left one.
  let supporter = query::supporter_key::get_supporter_key()
    .await
    .unwrap()
    .is_none();
  if supporter {
    query::supporter_key::store_supporter_key(
      &k.id,
      crate::encryption::encrypt_data(
        &k.id.0,
        b"cc-supporter-key",
        &query::supporter_key::ASSOCIATED_DATA,
      )
      .await
      .unwrap(),
    )
    .await
    .unwrap();
  }

  // ==== what the conversion must cover ====

  let secret_uuid = crate::db::sql::id_uuid(&secret.id).unwrap();
  let mut held = vec![
    Held {
      label: "secret",
      table: "secrets",
      prefix: "data",
      id: Some(secret_uuid),
      associated_data: secret.id.0.clone(),
      plaintext: String::from("cc-v2"),
      keeps_stamp: true,
    },
    Held {
      label: "second secret",
      table: "secrets",
      prefix: "data",
      id: Some(crate::db::sql::id_uuid(&second.id).unwrap()),
      associated_data: second.id.0.clone(),
      plaintext: String::from("cc-second"),
      keeps_stamp: true,
    },
    Held {
      label: "moved-in secret",
      table: "secrets",
      prefix: "data",
      id: Some(crate::db::sql::id_uuid(&moved_in.id).unwrap()),
      associated_data: moved_in.id.0.clone(),
      plaintext: String::from("cc-moved"),
      keeps_stamp: true,
    },
    Held {
      label: "file",
      table: "nodes",
      prefix: "data",
      id: Some(crate::db::sql::id_uuid(&file.id).unwrap()),
      associated_data: file.id.0.clone(),
      plaintext: String::from("cc-file"),
      keeps_stamp: true,
    },
    Held {
      label: "provider credential",
      table: "providers",
      prefix: "credential",
      id: Some(provider_uuid),
      associated_data: provider_id.0.clone(),
      plaintext: String::from("cc-credential"),
      keeps_stamp: true,
    },
    Held {
      label: "login provider client secret",
      table: "login_providers",
      prefix: "credential",
      id: Some(login_uuid),
      associated_data: LoginProviderId::from_u128(
        login_uuid.as_u128(),
      )
      .0,
      plaintext: String::from("cc-client-secret"),
      keeps_stamp: true,
    },
    Held {
      label: "TOTP secret",
      table: "users",
      prefix: "totp",
      id: Some(crate::db::sql::id_uuid(&totp_user.id).unwrap()),
      associated_data: totp_user.id.0.clone(),
      plaintext: String::from("cc-totp-secret"),
      keeps_stamp: false,
    },
  ];
  if supporter {
    held.push(Held {
      label: "supporter key",
      table: "supporter_key",
      prefix: "data",
      id: None,
      associated_data: String::from(
        query::supporter_key::ASSOCIATED_DATA,
      ),
      plaintext: String::from("cc-supporter-key"),
      keeps_stamp: false,
    });
  }
  // The checkpoints: the secret's two versions, the second secret's
  // and the moved-in one's create, the file's.
  for (target, label) in [
    (
      CheckpointTarget::Secret(secret.id.clone()),
      "secret checkpoint",
    ),
    (
      CheckpointTarget::Secret(second.id.clone()),
      "second checkpoint",
    ),
    (
      CheckpointTarget::Secret(moved_in.id.clone()),
      "moved-in checkpoint",
    ),
    (CheckpointTarget::Node(file.id.clone()), "file checkpoint"),
  ] {
    for record in query::checkpoint::list_checkpoint_records(target)
      .await
      .unwrap()
    {
      assert_eq!(record.encryption_key.0, k.id.0, "{label} under k");
      let plaintext =
        crate::encryption::decrypt_checkpoint(record.clone())
          .await
          .unwrap()
          .data
          .unwrap();
      held.push(Held {
        label,
        table: "checkpoints",
        prefix: "data",
        id: Some(crate::db::sql::id_uuid(&record.id).unwrap()),
        associated_data: record.id.0.clone(),
        plaintext,
        keeps_stamp: true,
      });
    }
  }
  assert_eq!(
    held.iter().filter(|row| row.table == "checkpoints").count(),
    5
  );

  // Everything on XChaCha20-Poly1305, but the moved-in secret's
  // data (and its checkpoint's, moved along): their data keys are
  // k's (XChaCha), their data still AES. The schema's nonce_cipher
  // reads the same off the nonces.
  let (moved_before, _) = moved_in_row_read(&held).await;
  assert!(moved_before.key.starts_with("$xchacha20poly1305$"));
  assert!(moved_before.data.starts_with("$aes256gcm$"));
  for row in
    held.iter().filter(|row| !row.label.starts_with("moved-in"))
  {
    row.assert_on(&k.id, "XChaCha20Poly1305").await;
  }
  let nonce_cipher = async |nonce: &str| -> Option<String> {
    sqlx::query_scalar("SELECT nonce_cipher($1)")
      .bind(nonce)
      .fetch_one(crate::db::pool())
      .await
      .unwrap()
  };
  assert_eq!(
    nonce_cipher(&moved_before.key_nonce).await.as_deref(),
    Some("XChaCha20Poly1305")
  );
  assert_eq!(
    nonce_cipher(&moved_before.data_nonce).await.as_deref(),
    Some("Aes256Gcm")
  );
  assert_eq!(nonce_cipher("not-a-nonce").await, None);
  assert_verification_on(&k.id, 81, "XChaCha20Poly1305").await;

  // A key awaiting initialization is not converted, and keeps its
  // cipher: re-encrypting takes it loaded.
  let cold = seeded_memory_key("cc-cold", 84).await;
  crate::encryption::encryption_keys().remove(&cold.id.0);
  let err = UpdateEncryptionKey {
    id: cold.id.clone(),
    cipher: Some(EncryptionKeyCipher::Aes256Gcm),
    name: None,
    path: None,
    provider: None,
    default: None,
    app: None,
    kms: None,
    parts: None,
  }
  .resolve(&args)
  .await
  .unwrap_err();
  assert_eq!(err.status, StatusCode::CONFLICT);
  let cold_after =
    query::encryption_key::get_encryption_key(&cold.id.0)
      .await
      .unwrap();
  assert_eq!(
    cold_after.cipher,
    EncryptionKeyCipher::XChaCha20Poly1305
  );
  assert!(!cipher_pending(&cold.id).await);
  // Its own cipher, sent along with another change (as Terraform
  // sends it with every update), re-encrypts nothing, so it takes
  // no loaded key either.
  let renamed = UpdateEncryptionKey {
    id: cold.id.clone(),
    cipher: Some(EncryptionKeyCipher::XChaCha20Poly1305),
    name: Some(String::from("cc-cold-renamed")),
    path: None,
    provider: None,
    default: None,
    app: None,
    kms: None,
    parts: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  assert_eq!(renamed.name, "cc-cold-renamed");
  assert_eq!(renamed.cipher, EncryptionKeyCipher::XChaCha20Poly1305);
  assert!(!cipher_pending(&cold.id).await);

  // ==== the conversion onto AES-256-GCM ====

  let stamps = async || {
    let mut stamps = Vec::new();
    for row in &held {
      stamps.push((row.label, row.read().await.1));
    }
    stamps
  };
  let environment = query::environment::get_environment(&env.id.0)
    .await
    .unwrap();
  let fingerprint = async || {
    crate::api::environments_fingerprint(std::slice::from_ref(
      &environment,
    ))
    .await
    .unwrap()
    .fingerprint
  };
  let before = stamps().await;
  let fingerprint_before = fingerprint().await;

  let update = |cipher: EncryptionKeyCipher| UpdateEncryptionKey {
    id: k.id.clone(),
    cipher: Some(cipher),
    name: None,
    path: None,
    provider: None,
    default: None,
    app: None,
    kms: None,
    parts: None,
  };
  let converted = update(EncryptionKeyCipher::Aes256Gcm)
    .resolve(&args)
    .await
    .unwrap();
  assert_eq!(converted.cipher, EncryptionKeyCipher::Aes256Gcm);
  assert_eq!(converted.unconverted_items, 0);
  assert!(!cipher_pending(&k.id).await);
  // The key's own verification blob too, checked against the key
  // before it replaced the stored one.
  assert_verification_on(&k.id, 81, "Aes256Gcm").await;
  for row in &held {
    row.assert_on(&k.id, "Aes256Gcm").await;
  }
  // The moved-in secret only had its data key rewrapped: the data
  // was AES already, and is byte for byte what it was.
  let (moved_after, _) = moved_in_row_read(&held).await;
  assert_eq!(moved_after.data, moved_before.data);
  assert_eq!(moved_after.data_nonce, moved_before.data_nonce);
  assert_ne!(moved_after.key, moved_before.key);
  // Unchanged contents: the stamps and the fingerprint hold.
  let after = stamps().await;
  for ((label, before), (_, after)) in before.iter().zip(&after) {
    let keeps = held
      .iter()
      .find(|row| row.label == *label)
      .is_some_and(|row| row.keeps_stamp);
    if keeps {
      assert_eq!(before, after, "{label}: keeps updated_at");
    }
  }
  assert_eq!(fingerprint().await, fingerprint_before);
  let usage = GetEncryptionKeyUsage { id: k.id.clone() }
    .resolve(&rargs)
    .await
    .unwrap();
  assert!(usage.stored_bytes > 0);

  // The setting is the conversion statement's alone: a connection
  // that ran one does not carry it into the next statement.
  {
    let mut conn = crate::db::pool().acquire().await.unwrap();
    sqlx::query(
      "WITH conversion AS (\
        SELECT set_config('cicada.cipher_conversion', 'on', true)\
      ) SELECT * FROM conversion",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    let setting: Option<String> = sqlx::query_scalar(
      "SELECT current_setting('cicada.cipher_conversion', true)",
    )
    .fetch_one(&mut *conn)
    .await
    .unwrap();
    assert_ne!(setting.as_deref(), Some("on"));
  }
  // A content write after the conversion bumps as usual, under the
  // new cipher.
  let secret_stamp = after
    .iter()
    .find(|(label, _)| *label == "secret")
    .unwrap()
    .1;
  UpdateSecretData {
    id: secret.id.clone(),
    data: String::from("cc-v3"),
    checkpoint_name: None,
    checkpoint_description: None,
  }
  .resolve(&args)
  .await
  .unwrap();
  held[0].plaintext = String::from("cc-v3");
  let (written, written_stamp) = held[0].read().await;
  assert!(written_stamp > secret_stamp, "a content write bumps");
  assert!(written.data.starts_with("$aes256gcm$"));

  // ==== data moved onto the key after the conversion ====

  // An environment under another (XChaCha) key moved onto k: its
  // secret's data keeps XChaCha, uncounted (nothing is pending).
  // Sending k's cipher again does nothing then: the same cipher only
  // finishes an unfinished re-encryption. The next change of k's
  // cipher (below) converts it with everything else.
  let env_other = CreateEnvironment {
    checkpoint_retention: None,
    name: String::from("cc-env-other"),
    parent: None,
    description: String::new(),
    encryption_key: Some(other.id.clone()),
  }
  .resolve(&args)
  .await
  .unwrap();
  let late = create_secret(&env_other.id, "CC_LATE", "cc-late").await;
  UpdateEnvironment {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    id: env_other.id.clone(),
    name: None,
    parent: None,
    description: None,
    encryption_key: Some(k.id.clone()),
  }
  .resolve(&args)
  .await
  .unwrap();
  let late_row = Held {
    label: "late secret",
    table: "secrets",
    prefix: "data",
    id: Some(crate::db::sql::id_uuid(&late.id).unwrap()),
    associated_data: late.id.0.clone(),
    plaintext: String::from("cc-late"),
    keeps_stamp: true,
  };
  assert!(
    late_row
      .read()
      .await
      .0
      .data
      .starts_with("$xchacha20poly1305$")
  );
  let key_entity = async || {
    GetEncryptionKey { id: k.id.clone() }
      .resolve(&rargs)
      .await
      .unwrap()
  };
  assert_eq!(key_entity().await.unconverted_items, 0);
  let blob = async || {
    query::encryption_key::get_encryption_key(&k.id.0)
      .await
      .unwrap()
      .verification_encrypted
  };
  let blob_before = blob().await;
  let resent = update(EncryptionKeyCipher::Aes256Gcm)
    .resolve(&args)
    .await
    .unwrap();
  assert_eq!(resent.unconverted_items, 0);
  assert!(!cipher_pending(&k.id).await);
  assert_eq!(blob().await, blob_before, "nor its verification blob");
  let (late_data, _) = late_row.read().await;
  assert!(
    late_data.data.starts_with("$xchacha20poly1305$"),
    "the same cipher sent again re-encrypts nothing"
  );
  // The move rewrapped its data key with k's cipher.
  assert!(late_data.key.starts_with("$aes256gcm$"));
  held.push(late_row);

  // ==== a conversion failing part way ====

  // The second secret's data spliced over with the first one's: it
  // no longer opens with its own data key, so it cannot be
  // re-encrypted.
  let second_uuid = crate::db::sql::id_uuid(&second.id).unwrap();
  let (second_data, _) = held[1].read().await;
  let (first_data, _) = held[0].read().await;
  sqlx::query(
    "UPDATE secrets SET data_data = $2, data_data_nonce = $3 \
    WHERE id = $1",
  )
  .bind(second_uuid)
  .bind(
    payload_bytes(&first_data.data, &first_data.data_nonce).unwrap(),
  )
  .bind(&first_data.data_nonce)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let err = update(EncryptionKeyCipher::XChaCha20Poly1305)
    .resolve(&args)
    .await
    .unwrap_err();
  let message = format!("{:#}", err.error);
  assert!(
    message.contains("the rest keep their previous cipher"),
    "{message}"
  );
  assert!(message.contains("CC_SECOND"), "{message}");
  // The cipher is saved, everything else converted, and the key
  // counts the one left.
  let entity = key_entity().await;
  assert_eq!(entity.cipher, EncryptionKeyCipher::XChaCha20Poly1305);
  assert_eq!(entity.unconverted_items, 1);
  assert!(cipher_pending(&k.id).await);
  for row in held.iter().filter(|row| row.label != "second secret") {
    row.assert_on(&k.id, "XChaCha20Poly1305").await;
  }
  // Listings count it too, for the keys with a pending conversion.
  let listed = crate::encryption::encryption_key_entities(vec![
    query::encryption_key::get_encryption_key(&k.id.0)
      .await
      .unwrap(),
    query::encryption_key::get_encryption_key(&other.id.0)
      .await
      .unwrap(),
  ])
  .await
  .unwrap();
  assert_eq!(listed[0].unconverted_items, 1);
  assert_eq!(listed[1].unconverted_items, 0);
  // Fixed (the row's own data back), sending the cipher again
  // converts the remainder.
  sqlx::query(
    "UPDATE secrets SET data_data = $2, data_data_nonce = $3 \
    WHERE id = $1",
  )
  .bind(second_uuid)
  .bind(
    payload_bytes(&second_data.data, &second_data.data_nonce)
      .unwrap(),
  )
  .bind(&second_data.data_nonce)
  .execute(crate::db::pool())
  .await
  .unwrap();
  let finished = update(EncryptionKeyCipher::XChaCha20Poly1305)
    .resolve(&args)
    .await
    .unwrap();
  assert_eq!(finished.unconverted_items, 0);
  assert!(!cipher_pending(&k.id).await);
  for row in &held {
    row.assert_on(&k.id, "XChaCha20Poly1305").await;
  }
  // Converted by the run failing part way already (its first step).
  assert_verification_on(&k.id, 81, "XChaCha20Poly1305").await;

  // ==== a key not matching its verification blob ====

  // A key loaded with other material than its record verifies (a
  // placeholder blob here): re-anchoring the record to it would leave
  // the real key unloadable. The run stops before any data, the
  // stored blob kept; the cipher is saved, and the key counts
  // everything under it as unconverted.
  let mismatched = seeded_memory_key("cc-mismatched", 85).await;
  let env_mismatched = CreateEnvironment {
    checkpoint_retention: None,
    name: String::from("cc-env-mismatched"),
    parent: None,
    description: String::new(),
    encryption_key: Some(mismatched.id.clone()),
  }
  .resolve(&args)
  .await
  .unwrap();
  let stray =
    create_secret(&env_mismatched.id, "CC_STRAY", "cc-stray").await;
  let err = UpdateEncryptionKey {
    id: mismatched.id.clone(),
    cipher: Some(EncryptionKeyCipher::Aes256Gcm),
    name: None,
    path: None,
    provider: None,
    default: None,
    app: None,
    kms: None,
    parts: None,
  }
  .resolve(&args)
  .await
  .unwrap_err();
  let message = format!("{:#}", err.error);
  assert!(
    message
      .contains("does not verify against its stored verification"),
    "{message}"
  );
  let record =
    query::encryption_key::get_encryption_key(&mismatched.id.0)
      .await
      .unwrap();
  assert_eq!(record.verification_encrypted, "verification-encrypted");
  assert_eq!(record.cipher, EncryptionKeyCipher::Aes256Gcm);
  assert!(cipher_pending(&mismatched.id).await);
  Held {
    label: "stray secret",
    table: "secrets",
    prefix: "data",
    id: Some(crate::db::sql::id_uuid(&stray.id).unwrap()),
    associated_data: stray.id.0.clone(),
    plaintext: String::from("cc-stray"),
    keeps_stamp: true,
  }
  .assert_on(&mismatched.id, "XChaCha20Poly1305")
  .await;
  // The secret and its create's checkpoint.
  let entity = GetEncryptionKey {
    id: mismatched.id.clone(),
  }
  .resolve(&rargs)
  .await
  .unwrap();
  assert_eq!(entity.unconverted_items, 2);

  // ==== cleanup ====

  crate::encryption::set_test_page_size(0);
  query::login_provider::delete_login_provider(
    &login_provider.provider_id,
  )
  .await
  .unwrap();
  crate::auth::login_provider::invalidate_cache();
  query::user::update_user_totp(&totp_user.id.0, None, Vec::new())
    .await
    .unwrap();
  if supporter {
    query::supporter_key::delete_supporter_key().await.unwrap();
  }
  for _ in 0..2 {
    sp::delete_provider(provider.id.0.clone()).await.unwrap();
  }
  purge_fs(&fs.id).await;
  for id in
    [&secret.id, &second.id, &moved_in.id, &late.id, &stray.id]
  {
    for _ in 0..2 {
      query::secret::delete_secret(id.0.clone()).await.unwrap();
    }
  }
  for id in [&env.id, &env_aes.id, &env_other.id, &env_mismatched.id]
  {
    purge_env(id).await;
  }
  for key in [&k.id, &aes.id, &other.id, &cold.id, &mismatched.id] {
    purge_key(key).await;
  }
}

/// The moved-in secret's stored envelope.
async fn moved_in_row_read(
  held: &[Held],
) -> (EncryptedData, chrono::DateTime<chrono::Utc>) {
  held
    .iter()
    .find(|row| row.label == "moved-in secret")
    .unwrap()
    .read()
    .await
}
