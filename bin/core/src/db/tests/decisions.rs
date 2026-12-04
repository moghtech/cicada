//! The rules decided by Max after the 2026-10-08 audit (FX-C-D1):
//! chosen onboarding keys (D2), node modes (D25), the content reads
//! of a file whose key awaits initialization (D28).

use cicada_client::api::write::*;
use mogh_error::StatusCode;
use mogh_pki::{EncodedKeyPair, PkiKind};
use mogh_resolver::Resolve as _;

use super::*;

/// D2 (C9-2): a chosen onboarding private key is taken as PKCS#8
/// (PEM, or base64 DER) or exactly 32 raw bytes, nothing else.
/// mogh_pki reads up to 32 characters as the raw Ed25519 seed, zero
/// padded, so `prod` was a key whose private half anyone derives
/// from the word; a value reading as a path was taken as the key
/// its text makes. Every refusal is a 400 naming the accepted
/// forms, never the value; a generated key (an empty value) is
/// unaffected.
pub(super) async fn chosen_onboarding_key_suite() {
  let admin = write_args(
    user_client("chosen-obk-admin", true, Vec::new()).await,
  );
  let create = |name: &str, private_key: &str| CreateOnboardingKey {
    name: String::from(name),
    private_key: Some(String::from(private_key)),
    enabled: true,
    expires: 0,
    device_key_max_age_secs: 0,
    groups: None,
    cidr_whitelist: None,
    device_delete_after_disconnect_secs: 0,
    issuer_id: None,
    rule_id: None,
  };

  let x25519 = EncodedKeyPair::generate(PkiKind::Mutual).unwrap();
  let refused = [
    ("a short phrase", String::from("prod")),
    ("31 raw bytes", "k".repeat(31)),
    ("33 bytes of no PKCS#8", "k".repeat(33)),
    ("32 bytes and a line break", format!("{}\n", "k".repeat(32))),
    ("an absolute path", String::from("/run/secrets/onboarding")),
    ("a file: spec", String::from("file:/etc/cicada/onboard.key")),
    ("a relative path", String::from("./keys/onboarding")),
    // Exactly 32 bytes, and still a path.
    (
      "a key file of 32 bytes",
      String::from("/etc/cicada/keys/onboarding.priv"),
    ),
    ("a public key", test_public_key("chosen-obk-public")),
    ("an X25519 key", String::from(x25519.private())),
    ("the all-zero key", "\0".repeat(32)),
  ];
  assert_eq!(refused[7].1.len(), 32);
  for (case, private_key) in &refused {
    let err = create("chosen-obk-refused", private_key)
      .resolve(&admin)
      .await
      .err()
      .unwrap_or_else(|| panic!("{case}: created"));
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{case}");
    let message = err.error.to_string();
    assert_eq!(
      message,
      crate::api::write::onboarding_key::INVALID_CHOSEN_KEY,
      "{case}"
    );
    let chain = format!("{:#}", err.error);
    if !private_key.trim().is_empty() {
      assert!(
        !chain.contains(private_key.trim()),
        "{case}: the value is repeated: {chain}"
      );
    }
  }
  let landed: i64 = sqlx::query_scalar(
    "SELECT COUNT(*) FROM onboarding_keys WHERE name = $1",
  )
  .bind("chosen-obk-refused")
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(landed, 0, "a refused key landed");

  // Exactly 32 raw bytes, used as the seed itself, as the
  // generated `O_..._O` keys are.
  let raw = "0123456789abcdef0123456789ABCDEF";
  let pkcs8 = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  let pem =
    mogh_pki::Pkcs8PrivateKey::from(String::from(pkcs8.private()))
      .as_pem();
  let other = EncodedKeyPair::generate(PkiKind::Signature).unwrap();
  for (name, private_key, public_key) in [
    (
      "chosen-obk-raw",
      String::from(raw),
      EncodedKeyPair::from_private_key(PkiKind::Signature, raw)
        .unwrap()
        .public
        .into_inner(),
    ),
    (
      "chosen-obk-der",
      String::from(pkcs8.private()),
      String::from(pkcs8.public()),
    ),
    ("chosen-obk-pem", pem, String::from(pkcs8.public())),
    // Surrounding whitespace is no part of a PKCS#8 key.
    (
      "chosen-obk-der-line",
      format!("{}\n", other.private()),
      String::from(other.public()),
    ),
  ] {
    let created = create(name, &private_key)
      .resolve(&admin)
      .await
      .unwrap_or_else(|e| panic!("{name}: {:#}", e.error));
    assert_eq!(created.private_key, private_key, "{name}");
    assert_eq!(created.created.public_key, public_key, "{name}");
    query::onboarding_key::delete_onboarding_key(
      created.created.id.0,
    )
    .await
    .unwrap();
  }

  // An empty (or blank) value still means a generated key.
  for blank in ["", "  "] {
    let created = create("chosen-obk-generated", blank)
      .resolve(&admin)
      .await
      .unwrap();
    assert!(
      created.private_key.starts_with("O_")
        && created.private_key.ends_with("_O")
        && created.private_key.len() == 32,
      "{blank:?}"
    );
    query::onboarding_key::delete_onboarding_key(
      created.created.id.0,
    )
    .await
    .unwrap();
  }
}

/// D25 (C4-7): a node `perm` is a file mode, at most 0o7777 (the
/// permission bits, setuid / setgid / sticky): CreateNode,
/// UpdateNode and SyncFilesystemFiles refuse anything above with a
/// 400 naming the limit, and write nothing. 0o7777 itself is taken.
/// (The database's `nodes_perm_range` CHECK holds the same range,
/// see schema_checks_suite.)
pub(super) async fn node_perm_range_suite() {
  use cicada_client::entities::node::NodeKind;

  let admin = write_args(
    user_client("perm-range-admin", true, Vec::new()).await,
  );
  let key = seeded_memory_key("perm-range-key", 70).await;
  let fs = keyed_filesystem("perm-range-fs", &key.id).await;
  let fs_uuid = crate::db::sql::id_uuid(&fs.id).unwrap();
  let nodes_named = async |name: &str| -> i64 {
    sqlx::query_scalar(
      "SELECT COUNT(*) FROM nodes WHERE filesystem = $1 AND name = $2",
    )
    .bind(fs_uuid)
    .bind(name)
    .fetch_one(crate::db::pool())
    .await
    .unwrap()
  };
  let refused = |case: &str, err: mogh_error::Error, perm: u16| {
    assert_eq!(err.status, StatusCode::BAD_REQUEST, "{case}");
    let chain = format!("{:#}", err.error);
    assert!(
      chain.contains(&format!("Invalid perm {perm:#o}"))
        && chain.contains("at most 0o7777"),
      "{case}: {chain}"
    );
  };

  for perm in [0o10000, u16::MAX] {
    for kind in [NodeKind::File, NodeKind::Folder] {
      let err = CreateNode {
        filesystem: fs.id.clone(),
        parent: 1,
        name: String::from("perm-refused"),
        kind,
        perm: Some(perm),
        data: (kind == NodeKind::File).then(|| String::from("x")),
        ..Default::default()
      }
      .resolve(&admin)
      .await
      .err()
      .unwrap_or_else(|| panic!("CreateNode {perm:#o}: created"));
      refused(&format!("CreateNode {kind:?} {perm:#o}"), err, perm);
    }
  }
  assert_eq!(nodes_named("perm-refused").await, 0);

  let file = CreateNode {
    filesystem: fs.id.clone(),
    parent: 1,
    name: String::from("perm-max.sh"),
    kind: NodeKind::File,
    perm: Some(0o7777),
    data: Some(String::from("#!/bin/sh")),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(file.perm, Some(0o7777));

  let err = UpdateNode {
    id: file.id.clone(),
    perm: Some(0o10000),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .expect_err("UpdateNode 0o10000: updated");
  refused("UpdateNode", err, 0o10000);
  let read = query::node::get_node_list_item(file.id.clone())
    .await
    .unwrap();
  assert_eq!(read.perm, Some(0o7777));
  let updated = UpdateNode {
    id: file.id.clone(),
    perm: Some(0o4755),
    ..Default::default()
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(updated.perm, Some(0o4755));

  let sync = |perm: u16| SyncFilesystemFiles {
    filesystem: fs.id.clone(),
    path: String::from("synced"),
    files: vec![
      SyncFilesystemFile {
        path: String::from("ok.txt"),
        data: String::from("ok"),
        perm: Some(0o644),
        interpolation: None,
      },
      SyncFilesystemFile {
        path: String::from("conf/bad.txt"),
        data: String::from("bad"),
        perm: Some(perm),
        interpolation: None,
      },
    ],
    delete_unlisted: false,
  };
  let err = sync(0o10000)
    .resolve(&admin)
    .await
    .expect_err("SyncFilesystemFiles 0o10000: synced");
  let chain = format!("{:#}", err.error);
  assert!(chain.contains("conf/bad.txt"), "{chain}");
  refused("SyncFilesystemFiles", err, 0o10000);
  for name in ["synced", "ok.txt", "bad.txt"] {
    assert_eq!(nodes_named(name).await, 0, "{name} was written");
  }
  sync(0o7777).resolve(&admin).await.unwrap();
  assert_eq!(nodes_named("bad.txt").await, 1);

  purge_fs(&fs.id).await;
  purge_key(&key.id).await;
}

/// D28: the reads serving a file's contents (GetNode, FindNode,
/// FindNodeWithPath) answer 409 for a file whose own encryption key
/// awaits initialization, naming the key and the file (the cause
/// `is_not_initialized` sees), as the secret exports and
/// GetFilesystemFiles refuse: `data: null` with a 200 could be taken
/// for an empty file. The metadata reads (FindNodeMetadata,
/// FindNodeMetadataWithPath, GetNodeInfo, ListNodes), folders, and
/// a write's answer stay as
/// they were; once the key is initialized the contents read again.
pub(super) async fn uninitialized_key_node_read_suite() {
  use cicada_client::{
    api::read::{
      FindNode, FindNodeMetadata, FindNodeMetadataWithPath,
      FindNodeWithPath, GetNode, GetNodeInfo, ListNodes,
    },
    entities::{encryption_key::EncryptionKeyKind, node::NodeKind},
  };

  let admin = user_client("cold-read-admin", true, Vec::new()).await;
  let created = CreateEncryptionKey {
    kms: false,
    cipher: None,
    name: String::from("cold-read-key"),
    kind: EncryptionKeyKind::Memory,
    key: None,
    path: None,
    provider: None,
    key_id: None,
    default: false,
    app: false,
    parts: Vec::new(),
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  let material = created.key.clone().unwrap();
  let fs = keyed_filesystem("cold-read-fs", &created.id).await;
  let create = async |name: &str, kind, data: Option<&str>| {
    CreateNode {
      filesystem: fs.id.clone(),
      parent: 1,
      name: String::from(name),
      kind,
      data: data.map(String::from),
      ..Default::default()
    }
    .resolve(&write_args(admin.clone()))
    .await
    .unwrap()
  };
  let file =
    create("cold.conf", NodeKind::File, Some("port = 1")).await;
  let folder = create("cold-dir", NodeKind::Folder, None).await;
  UninitializeEncryptionKey {
    id: created.id.clone(),
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();

  let reads = read_args(admin.clone());
  let get = |id: &cicada_client::entities::node::NodeId,
             interpolated: bool| GetNode {
    id: id.clone(),
    interpolated,
    environments: Vec::new(),
  };
  let refused = |case: &str, err: mogh_error::Error| {
    assert_eq!(err.status, StatusCode::CONFLICT, "{case}");
    assert!(
      crate::encryption::is_not_initialized(&err),
      "{case}: {:#}",
      err.error
    );
    let message = err.error.to_string();
    assert!(
      message.contains("'cold-read-key'")
        && message.contains("'cold.conf'"),
      "{case}: {message}"
    );
  };
  for interpolated in [false, true] {
    refused(
      &format!("GetNode interpolated={interpolated}"),
      get(&file.id, interpolated)
        .resolve(&reads)
        .await
        .expect_err("GetNode served the file"),
    );
  }
  refused(
    "FindNode",
    FindNode::with_inode(
      fs.id.clone(),
      file.inode,
      false,
      Vec::new(),
    )
    .resolve(&reads)
    .await
    .expect_err("FindNode served the file"),
  );
  refused(
    "FindNodeWithPath",
    FindNodeWithPath {
      filesystem: fs.id.clone(),
      path: std::path::PathBuf::from("cold.conf"),
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(&reads)
    .await
    .expect_err("FindNodeWithPath served the file"),
  );

  // The metadata reads, folders and a write's answer: as before.
  let metadata = FindNodeMetadata::with_inode(
    fs.id.clone(),
    file.inode,
    false,
    Vec::new(),
  )
  .resolve(&reads)
  .await
  .unwrap();
  assert_eq!(metadata.id.0, file.id.0);
  let by_path =
    FindNodeMetadataWithPath::new(fs.id.clone(), "cold.conf")
      .resolve(&reads)
      .await
      .unwrap();
  assert_eq!(by_path.id.0, file.id.0);
  GetNodeInfo {
    id: file.id.clone(),
  }
  .resolve(&reads)
  .await
  .unwrap();
  assert_eq!(
    ListNodes::all(fs.id.clone(), 1)
      .resolve(&reads)
      .await
      .unwrap()
      .len(),
    2
  );
  assert!(
    get(&folder.id, false)
      .resolve(&reads)
      .await
      .unwrap()
      .data
      .is_none()
  );
  let renamed = UpdateNode {
    id: file.id.clone(),
    name: Some(String::from("cold.toml")),
    ..Default::default()
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(
    (renamed.name.as_str(), renamed.data),
    ("cold.toml", None)
  );

  InitializeEncryptionKey {
    id: created.id.clone(),
    key: material,
  }
  .resolve(&write_args(admin.clone()))
  .await
  .unwrap();
  assert_eq!(
    get(&file.id, false)
      .resolve(&reads)
      .await
      .unwrap()
      .data
      .as_deref(),
    Some("port = 1")
  );

  purge_fs(&fs.id).await;
  purge_key(&created.id).await;
}

/// D-C6 (C3-7): the reads serving a secret's value (GetSecret,
/// FindSecret) answer 409 for a secret whose encryption key awaits
/// initialization, naming the key and the secret (the cause
/// `is_not_initialized` sees), as GetNode / FindNode answer a file
/// (D28) and the exports refuse it: `data: null` with a 200 could be
/// taken for an empty secret (a secret created without a value
/// holds the empty one, refused alike). The metadata reads
/// (GetSecretInfo, ListSecrets) and a write's answer stay lenient;
/// once the key is initialized the value reads again.
pub(super) async fn uninitialized_key_secret_read_suite() {
  use cicada_client::{
    api::read::{FindSecret, GetSecret, GetSecretInfo, ListSecrets},
    entities::encryption_key::EncryptionKeyKind,
  };

  let admin =
    user_client("cold-secret-admin", true, Vec::new()).await;
  let writes = || write_args(admin.clone());
  let created = CreateEncryptionKey {
    kms: false,
    cipher: None,
    name: String::from("cold-secret-key"),
    kind: EncryptionKeyKind::Memory,
    key: None,
    path: None,
    provider: None,
    key_id: None,
    default: false,
    app: false,
    parts: Vec::new(),
  }
  .resolve(&writes())
  .await
  .unwrap();
  let material = created.key.clone().unwrap();
  let env = CreateEnvironment {
    name: String::from("cold-secret-env"),
    parent: None,
    description: String::new(),
    encryption_key: Some(created.id.clone()),
    checkpoint_retention: None,
  }
  .resolve(&writes())
  .await
  .unwrap();
  let create = |name: &str, data: Option<&str>| CreateSecret {
    name: String::from(name),
    environment: env.id.clone(),
    description: String::new(),
    data: data.map(String::from),
    checkpoint_name: None,
    checkpoint_description: None,
    checkpoint_retention: None,
  };
  let secret = create("DB_PASSWORD", Some("hunter2"))
    .resolve(&writes())
    .await
    .unwrap();
  let blank =
    create("NOT_SET", None).resolve(&writes()).await.unwrap();
  assert_eq!(blank.data.as_deref(), Some(""));
  UninitializeEncryptionKey {
    id: created.id.clone(),
  }
  .resolve(&writes())
  .await
  .unwrap();

  let reads = read_args(admin.clone());
  let refused = |case: &str, err: mogh_error::Error| {
    assert_eq!(err.status, StatusCode::CONFLICT, "{case}");
    assert!(
      crate::encryption::is_not_initialized(&err),
      "{case}: {:#}",
      err.error
    );
    assert_eq!(
      err.error.to_string(),
      "Encryption key 'cold-secret-key' awaits initialization: the \
       value of secret 'DB_PASSWORD' cannot be read until it is \
       initialized",
      "{case}"
    );
  };
  refused(
    "GetSecret",
    GetSecret {
      id: secret.id.clone(),
    }
    .resolve(&reads)
    .await
    .expect_err("GetSecret served the secret"),
  );
  let blank_refused = GetSecret {
    id: blank.id.clone(),
  }
  .resolve(&reads)
  .await
  .expect_err("GetSecret served the empty value as known");
  assert_eq!(blank_refused.status, StatusCode::CONFLICT);
  for environment in
    [env.id.0.clone(), String::from("cold-secret-env")]
  {
    refused(
      &format!("FindSecret in {environment}"),
      FindSecret {
        name: String::from("DB_PASSWORD"),
        environment,
      }
      .resolve(&reads)
      .await
      .expect_err("FindSecret served the secret"),
    );
  }

  // The metadata reads and a write's answer: as before.
  GetSecretInfo {
    id: secret.id.clone(),
  }
  .resolve(&reads)
  .await
  .unwrap();
  assert_eq!(
    ListSecrets {
      environments: vec![env.id.clone()],
      terms: Vec::new(),
      limit: None,
      page: None,
      sort_by: Default::default(),
      sort_desc: None,
      local_only: false,
    }
    .resolve(&reads)
    .await
    .unwrap()
    .secrets
    .len(),
    2
  );
  let updated = UpdateSecret {
    id: secret.id.clone(),
    name: None,
    environment: None,
    description: Some(String::from("the database's")),
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
  }
  .resolve(&writes())
  .await
  .unwrap();
  assert_eq!(
    (updated.description.as_str(), updated.data),
    ("the database's", None)
  );

  InitializeEncryptionKey {
    id: created.id.clone(),
    key: material,
  }
  .resolve(&writes())
  .await
  .unwrap();
  assert_eq!(
    GetSecret {
      id: secret.id.clone(),
    }
    .resolve(&reads)
    .await
    .unwrap()
    .data
    .as_deref(),
    Some("hunter2")
  );

  purge_env(&env.id).await;
  purge_key(&created.id).await;
}

/// D18 (C5-6): Vault providers take a `namespace` (sent as
/// `X-Vault-Namespace` with every request: the mock refuses one
/// without it), a `kv_mount` (a nested one here: the mapping's and
/// the key's `path` are locations under it) and an `auth_mount`.
/// Refused (400) on other kinds, or written with surrounding
/// slashes / whitespace, a dot or empty segment, an AppRole mount
/// outside `auth/`. Unset reads back null; an update leaves a field
/// it does not send, clears one sent as "". Readers without
/// `provider:read` get them redacted. On a key provider keys live
/// on, changing one takes `encryption_key:custody`, like the
/// endpoint.
pub(super) async fn vault_settings_suite() {
  use cicada_client::{
    api::read::GetProvider,
    entities::{
      encryption_key::EncryptionKeyKind, provider::ProviderKind,
      secret_mapping::SecretMappingMode,
    },
  };
  use serde_json::json;

  let vault = super::vault_mock::MockVault::start().await;
  vault.require_namespace("admin/team-a");
  vault.put("teams/a/app", json!({ "A": "1" }));
  let token = std::env::temp_dir().join(format!(
    "cicada-test-{}-vault-settings-token",
    crate::db::sql::new_id()
  ));
  std::fs::write(&token, "test-token").unwrap();
  let token = token.to_string_lossy().to_string();
  let no_custody =
    write_args(custody_free_client("vs-no-custody").await);
  let admin = write_args(admin_client("vs-admin").await);
  let reader =
    read_args(listing_user_client("vs-reader", Vec::new()).await);

  let secret_provider =
    |name: &str, kind, settings: [Option<&str>; 3]| {
      let [namespace, kv_mount, auth_mount] = settings;
      CreateProvider {
        kms_id: None,
        certificate: None,
        certificate_key: None,
        certificate_path: None,
        certificate_key_path: None,
        poll_interval_secs: None,
        name: String::from(name),
        kind,
        endpoint: vault.endpoint(),
        auth_endpoint: (kind == ProviderKind::Barbican)
          .then(|| String::from("https://keystone.vs.invalid:5000")),
        credential_id: (kind == ProviderKind::Barbican)
          .then(|| String::from("vs-app-cred")),
        namespace: namespace.map(String::from),
        kv_mount: kv_mount.map(String::from),
        auth_mount: auth_mount.map(String::from),
        credential: None,
        encryption_key: None,
        token_path: Some(token.clone()),
        cache_ttl_secs: None,
        role: None,
        federation_idp: None,
        federation_protocol: None,
        project_id: None,
        jwt_path: None,
      }
    };
  let bad_request = |case: &str, result: mogh_error::Result<_>| {
    let err = result
      .map(|_: cicada_client::entities::provider::ProviderRecord| ())
      .expect_err(case);
    assert_eq!(
      err.status,
      StatusCode::BAD_REQUEST,
      "{case}: {:#}",
      err.error
    );
    format!("{:#}", err.error)
  };

  // Another kind takes none of them.
  let message = bad_request(
    "a Barbican namespace",
    secret_provider(
      "vs-barbican",
      ProviderKind::Barbican,
      [Some("admin"), None, None],
    )
    .resolve(&admin)
    .await,
  );
  assert!(
    message.contains("'namespace' only applies to 'Vault'"),
    "{message}"
  );
  // Malformed values, each refused before anything is stored.
  for (field, value) in [
    (0, "/admin"),
    (0, "admin/"),
    (0, " admin"),
    (0, "admin\t"),
    (0, "ädmin"),
    (1, "teams//a"),
    (1, "teams/../a"),
    (1, "teams/a?list=true"),
    (2, "approle"),
    (2, "auth/"),
    (2, "auth/team%2fapprole"),
  ] {
    let mut settings = [None; 3];
    settings[field] = Some(value);
    bad_request(
      &format!("{field} {value:?}"),
      secret_provider("vs-malformed", ProviderKind::Vault, settings)
        .resolve(&admin)
        .await,
    );
  }
  // Without the namespace, the probe is refused by the Vault.
  let message = bad_request(
    "no namespace",
    secret_provider("vs-root", ProviderKind::Vault, [None; 3])
      .resolve(&admin)
      .await,
  );
  assert!(message.contains("verification failed"), "{message}");

  let provider = secret_provider(
    "vs-secret",
    ProviderKind::Vault,
    [
      Some("admin/team-a"),
      Some("teams/a"),
      Some("auth/team-approle"),
    ],
  )
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(
    (
      provider.namespace.as_deref(),
      provider.kv_mount.as_deref(),
      provider.auth_mount.as_deref()
    ),
    (
      Some("admin/team-a"),
      Some("teams/a"),
      Some("auth/team-approle")
    )
  );
  // Read in the namespace, under the nested mount: the map at
  // `teams/a/app`, the mapping's `path` being `app`.
  let environment = environment("vs-env").await;
  let mapping = CreateSecretMapping {
    name: String::from("vs-map"),
    environment: environment.clone(),
    provider: provider.id.clone(),
    position: None,
    mode: Some(SecretMappingMode::Map),
    path: Some(String::from("app")),
    field: None,
  }
  .resolve(&no_custody)
  .await
  .unwrap();
  let entries = crate::secret_providers::fetch_mapping_entries(
    &mapping, &provider,
  )
  .await
  .unwrap();
  assert_eq!(entries.keys().collect::<Vec<_>>(), ["A"]);
  // Readers without `provider:read` get the connection config
  // redacted.
  let read = GetProvider {
    id: provider.id.clone(),
  }
  .resolve(&reader)
  .await
  .unwrap();
  assert_eq!(
    (read.namespace, read.kv_mount, read.auth_mount),
    (None, None, None)
  );

  // An update leaves what it does not send, and clears "".
  let update =
    |namespace: Option<&str>,
     kv_mount: Option<&str>,
     auth_mount: Option<&str>| UpdateProvider {
      certificate: None,
      certificate_key: None,
      certificate_path: None,
      certificate_key_path: None,
      clear_credential: None,
      poll_interval_secs: None,
      id: provider.id.clone(),
      name: None,
      endpoint: None,
      auth_endpoint: None,
      credential_id: None,
      namespace: namespace.map(String::from),
      kv_mount: kv_mount.map(String::from),
      auth_mount: auth_mount.map(String::from),
      credential: None,
      encryption_key: None,
      token_path: None,
      cache_ttl_secs: None,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    };
  let updated = UpdateProvider {
    name: Some(String::from("vs-secret-renamed")),
    ..update(None, None, None)
  }
  .resolve(&no_custody)
  .await
  .unwrap();
  assert_eq!(
    (
      updated.namespace.as_deref(),
      updated.kv_mount.as_deref(),
      updated.auth_mount.as_deref()
    ),
    (
      Some("admin/team-a"),
      Some("teams/a"),
      Some("auth/team-approle")
    )
  );
  let updated = update(None, None, Some(""))
    .resolve(&no_custody)
    .await
    .unwrap();
  assert_eq!(updated.auth_mount, None);
  assert_eq!(updated.kv_mount.as_deref(), Some("teams/a"));
  bad_request(
    "a dot segment on update",
    update(Some("admin/../root"), None, None)
      .resolve(&no_custody)
      .await,
  );

  // A key provider: an External key lives under the nested mount,
  // its stored location the path under it, and loads from there.
  let key_provider = CreateProvider {
    cache_ttl_secs: None,
    poll_interval_secs: None,
    name: String::from("vs-keys"),
    kind: ProviderKind::Vault,
    endpoint: vault.endpoint(),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    namespace: Some(String::from("admin/team-a")),
    kv_mount: Some(String::from("teams/a")),
    auth_mount: None,
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: Some(token.clone()),
    certificate_path: None,
    certificate_key_path: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  }
  .resolve(&admin)
  .await
  .unwrap();
  assert_eq!(key_provider.auth_mount, None);
  let key = CreateEncryptionKey {
    name: String::from("vs-key"),
    kind: EncryptionKeyKind::External,
    key: None,
    path: Some(String::from("keys/k1")),
    provider: Some(key_provider.id.clone()),
    key_id: None,
    default: false,
    app: false,
    kms: false,
    cipher: None,
    parts: Vec::new(),
  }
  .resolve(&no_custody)
  .await
  .unwrap();
  assert!(vault.get("teams/a/keys/k1").is_some());
  let stored: Option<String> = sqlx::query_scalar(
    "SELECT key FROM encryption_keys WHERE id = $1",
  )
  .bind(crate::db::sql::id_uuid(&key.id).unwrap())
  .fetch_one(crate::db::pool())
  .await
  .unwrap();
  assert_eq!(stored.as_deref(), Some("keys/k1"));
  crate::encryption::encryption_keys().remove(&key.id.0);
  crate::encryption::usable_encryption_key(&key.id.0)
    .await
    .unwrap();
  let read = GetProvider {
    id: key_provider.id.clone(),
  }
  .resolve(&reader)
  .await
  .unwrap();
  assert_eq!(read.kv_mount, None);
  // A key lives on it: the mounts and namespace take custody, like
  // the endpoint (they relocate every key).
  let move_mount = |kv_mount: &str| UpdateProvider {
    clear_credential: None,
    cache_ttl_secs: None,
    poll_interval_secs: None,
    id: key_provider.id.clone(),
    name: None,
    endpoint: None,
    auth_endpoint: None,
    credential_id: None,
    namespace: None,
    kv_mount: Some(String::from(kv_mount)),
    auth_mount: None,
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  };
  let err = move_mount("teams/b")
    .resolve(&no_custody)
    .await
    .expect_err("moved the mount keys live under without custody");
  assert_eq!(err.status, StatusCode::FORBIDDEN);
  let moved = move_mount("teams/b").resolve(&admin).await.unwrap();
  assert_eq!(moved.kv_mount.as_deref(), Some("teams/b"));
  move_mount("teams/a").resolve(&admin).await.unwrap();

  // A key moves to another provider only when its stored location
  // loads through the target: a same-kind provider whose store
  // does not hold it is refused with nothing re-pointed, the way
  // a Disk key's `path` move verifies the new file.
  let key_provider_at = |name: &str, kv_mount: &str| CreateProvider {
    cache_ttl_secs: None,
    poll_interval_secs: None,
    name: String::from(name),
    kind: ProviderKind::Vault,
    endpoint: vault.endpoint(),
    auth_endpoint: None,
    kms_id: None,
    credential_id: None,
    namespace: Some(String::from("admin/team-a")),
    kv_mount: Some(String::from(kv_mount)),
    auth_mount: None,
    credential: None,
    certificate: None,
    certificate_key: None,
    encryption_key: None,
    token_path: Some(token.clone()),
    certificate_path: None,
    certificate_key_path: None,
    role: None,
    federation_idp: None,
    federation_protocol: None,
    project_id: None,
    jwt_path: None,
  };
  let move_key =
    |target: &cicada_client::entities::provider::ProviderId| {
      UpdateEncryptionKey {
        kms: None,
        cipher: None,
        id: key.id.clone(),
        name: None,
        path: None,
        provider: Some(target.clone()),
        default: None,
        app: None,
        parts: None,
      }
    };
  let wrong_mount = key_provider_at("vs-keys-2", "teams/b")
    .resolve(&admin)
    .await
    .unwrap();
  let err = move_key(&wrong_mount.id)
    .resolve(&admin)
    .await
    .expect_err("moved the key onto a store not holding it");
  let message = format!("{:#}", err.error);
  assert!(
    message.contains("does not load through provider"),
    "{message}"
  );
  // Still on its provider, still loading.
  crate::encryption::encryption_keys().remove(&key.id.0);
  crate::encryption::usable_encryption_key(&key.id.0)
    .await
    .unwrap();
  // A target holding the location takes the move.
  let right_mount = key_provider_at("vs-keys-3", "teams/a")
    .resolve(&admin)
    .await
    .unwrap();
  let moved_key =
    move_key(&right_mount.id).resolve(&admin).await.unwrap();
  assert_eq!(
    moved_key.provider.as_ref().unwrap().0,
    right_mount.id.0
  );

  // Cleanup.
  query::secret_mapping::delete_secret_mapping(mapping.id.0.clone())
    .await
    .unwrap();
  for _ in 0..2 {
    query::provider::delete_provider(provider.id.0.clone())
      .await
      .unwrap();
  }
  purge_key(&key.id).await;
  for _ in 0..2 {
    query::provider::delete_provider(key_provider.id.0.clone())
      .await
      .unwrap();
    query::provider::delete_provider(wrong_mount.id.0.clone())
      .await
      .unwrap();
    query::provider::delete_provider(right_mount.id.0.clone())
      .await
      .unwrap();
  }
  purge_env(&environment).await;
}

/// D19 (C5-13): a Vault Path mode mapping's remote state covers its
/// nested secrets too. A placeholder may name one
/// (`[[db/password]]`), and rotating it must move the environments'
/// fingerprint, which devices compare before refetching: the state
/// used to list the location's own names only, so the mounted value
/// stayed old until something else changed.
pub(super) async fn nested_path_state_suite() {
  use cicada_client::entities::{
    provider::ProviderKind, secret_mapping::SecretMappingMode,
  };
  use serde_json::json;

  let vault = super::vault_mock::MockVault::start().await;
  vault.put("secret/nps/A", json!({ "value": "a" }));
  vault.put("secret/nps/db/password", json!({ "value": "p1" }));
  let token = std::env::temp_dir().join(format!(
    "cicada-test-{}-nps-token",
    crate::db::sql::new_id()
  ));
  std::fs::write(&token, "test-token").unwrap();
  let provider = query::provider::create_provider(
    query::provider::CreateProviderQuery {
      kms_id: None,
      certificate_path: None,
      certificate_key_path: None,
      poll_interval_secs: 300,
      id: crate::db::sql::new_id(),
      name: String::from("nps-vault"),
      kind: ProviderKind::Vault,
      endpoint: vault.endpoint(),
      auth_endpoint: None,
      credential_id: None,
      namespace: None,
      kv_mount: None,
      auth_mount: None,
      token_path: Some(token.to_string_lossy().to_string()),
      encryption_key: None,
      credential: None,
      // Every fingerprint reads the store afresh.
      cache_ttl_secs: 0,
      role: None,
      federation_idp: None,
      federation_protocol: None,
      project_id: None,
      jwt_path: None,
    },
  )
  .await
  .unwrap();
  let env = environment("nps-env").await;
  query::secret_mapping::create_secret_mapping(
    query::secret_mapping::CreateSecretMappingQuery {
      id: crate::db::sql::new_id(),
      name: String::from("nps-map"),
      environment: crate::db::sql::id_uuid(&env).unwrap(),
      provider: crate::db::sql::id_uuid(&provider.id).unwrap(),
      position: 0,
      mode: SecretMappingMode::Path,
      path: String::from("secret/nps"),
      field: None,
    },
  )
  .await
  .unwrap();
  let record =
    query::environment::get_environment(&env.0).await.unwrap();
  let fingerprint = async || {
    crate::api::read::secret::environments_fingerprint(
      std::slice::from_ref(&record),
    )
    .await
    .unwrap()
  };

  let before = fingerprint().await;
  assert!(!before.volatile);
  // Unchanged store, unchanged fingerprint.
  assert_eq!(fingerprint().await.fingerprint, before.fingerprint);
  vault.put("secret/nps/db/password", json!({ "value": "p2" }));
  let rotated = fingerprint().await;
  assert!(!rotated.volatile);
  assert_ne!(
    rotated.fingerprint, before.fingerprint,
    "rotating a nested secret left the fingerprint as it was"
  );
  // A secret deeper still, and a new nested folder, move it too.
  vault
    .put("secret/nps/db/replica/password", json!({ "value": "r" }));
  let deeper = fingerprint().await;
  assert_ne!(deeper.fingerprint, rotated.fingerprint);

  for _ in 0..2 {
    query::provider::delete_provider(provider.id.0.clone())
      .await
      .unwrap();
  }
  purge_env(&env).await;
}

/// D16 (C2-2 / C2-8): the writes minting lasting access (an admin
/// or admin user, onboarding and recovery keys, devices and
/// device keys) and the ones widening an existing credential's
/// reach (enabling a user, an api key or a signing key again,
/// widening a whitelist, granting admin) need, from a SESSION, a
/// login within `reauthentication_window_seconds`, as the auth
/// management api asks for its credential changes: a leaked
/// session jwt does not mint an admin or an onboarding key
/// hours later. The automation credentials (api keys, their
/// tokens, signing keys) have no login and stay unaffected, and
/// narrowing stays open to everyone. Over HTTP here: the login
/// time travels from the auth middleware to the write.
pub(super) async fn recent_login_http_suite() {
  use axum::{
    Router, body::Body, extract::ConnectInfo, http::StatusCode,
  };
  use tower::ServiceExt as _;

  use crate::auth::sign_session_jwt;

  let user = query::user::create_user(CreateUser {
    username: String::from("recent-login-http"),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin: Some(true),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let now = chrono::Utc::now().timestamp() as u64;
  // Logged in two hours ago, the session itself still valid.
  let stale = sign_session_jwt(&user.id.0, now - 7_200, now + 3_600);
  let fresh = sign_session_jwt(&user.id.0, now - 10, now + 3_600);
  let api_secret = "recent-login-http-secret";
  let key = query::api_key::create_api_key(
    query::api_key::CreateApiKeyQuery {
      user: user.id.clone(),
      name: String::from("recent-login-http-key"),
      key: String::from("K_recent_login_http_key_K"),
      secret: bcrypt::hash(api_secret, 4).unwrap(),
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();
  let token = crate::auth::token::mint_api_token_for_key(
    key.id.clone(),
    query::user::get_user_entity(user.id.0.clone())
      .await
      .unwrap(),
    String::from("recent-login-http"),
    None,
  )
  .await
  .unwrap()
  .token;

  let app = Router::new()
    .nest("/write", crate::api::write::router())
    .layer(mogh_server::session::memory_session_layer(
      crate::config::core_config(),
    ));
  let create = |name: &str, headers: Vec<(&'static str, String)>| {
    let mut request =
      axum::http::Request::post("/write/CreateOnboardingKey")
        .header("content-type", "application/json");
    for (header, value) in headers {
      request = request.header(header, value);
    }
    let mut request = request
      .body(Body::from(format!(r#"{{"name": "{name}"}}"#)))
      .unwrap();
    request
      .extensions_mut()
      .insert(ConnectInfo(std::net::SocketAddr::new(TEST_IP, 12345)));
    let app = app.clone();
    async move {
      let response = app.oneshot(request).await.unwrap();
      let status = response.status();
      let body =
        axum::body::to_bytes(response.into_body(), usize::MAX)
          .await
          .unwrap();
      (status, String::from_utf8_lossy(&body).into_owned())
    }
  };

  let (status, body) = create(
    "recent-login-stale",
    vec![("authorization", format!("Bearer {stale}"))],
  )
  .await;
  assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
  assert!(body.contains("Reauthentication required"), "{body}");
  for (name, headers) in [
    (
      "recent-login-fresh",
      vec![("authorization", format!("Bearer {fresh}"))],
    ),
    (
      "recent-login-api-key",
      vec![
        ("x-api-key", key.key.clone()),
        ("x-api-secret", String::from(api_secret)),
      ],
    ),
    (
      "recent-login-api-token",
      vec![("x-api-token", token.clone())],
    ),
  ] {
    let (status, body) = create(name, headers).await;
    assert_eq!(status, StatusCode::OK, "{name}: {body}");
  }
  sqlx::query(
    "DELETE FROM onboarding_keys WHERE name LIKE 'recent-login-%'",
  )
  .execute(crate::db::pool())
  .await
  .unwrap();
}

/// D16 write by write (see [recent_login_http_suite]): from a
/// session logged in two hours ago (the window is 15 minutes), each
/// write minting lasting access or widening a credential's reach is
/// a 403 "Reauthentication required"; a fresh session and a
/// credential without a login (an api key's or signing key's
/// request: `authenticated_at` None) pass, and so do narrowing and
/// the writes granting nothing.
pub(super) async fn recent_login_suite() {
  use crate::api::write::WriteArgs;

  fn reauthenticate<T>(case: &str, result: mogh_error::Result<T>) {
    match result {
      Ok(_) => panic!("{case}: passed without a recent login"),
      Err(err) => {
        assert_eq!(err.status, StatusCode::FORBIDDEN, "{case}");
        assert!(
          err
            .error
            .to_string()
            .starts_with("Reauthentication required"),
          "{case}: {:#}",
          err.error
        );
      }
    }
  }
  fn passes<T>(case: &str, result: mogh_error::Result<T>) -> T {
    result.unwrap_or_else(|e| panic!("{case}: {:#}", e.error))
  }

  let now = chrono::Utc::now().timestamp() as u64;
  let caller = admin_client("rl-admin").await;
  let caller_id = caller.as_user().unwrap().id.clone();
  let session = |at: u64| WriteArgs {
    authenticated_at: Some(at),
    ..write_args(caller.clone())
  };
  let stale = session(now - 7_200);
  let fresh = session(now - 5);
  let automation = write_args(caller.clone());
  let new_user = |name: &str, admin: Option<bool>| CreateUser {
    username: String::from(name),
    password: None,
    avatar: None,
    enabled: true,
    groups: None,
    admin,
    cidr_whitelist: None,
  };

  // Users: an admin minted, not a plain user.
  reauthenticate(
    "CreateUser admin",
    new_user("rl-admin-stale", Some(true)).resolve(&stale).await,
  );
  passes(
    "CreateUser admin, fresh",
    new_user("rl-admin-fresh", Some(true)).resolve(&fresh).await,
  );
  passes(
    "CreateUser admin, api key",
    new_user("rl-admin-key", Some(true))
      .resolve(&automation)
      .await,
  );
  let target = passes(
    "CreateUser plain",
    new_user("rl-target", None).resolve(&stale).await,
  );
  let update_user = || UpdateUser {
    id: target.id.clone(),
    username: None,
    enabled: None,
    groups: None,
    admin: None,
    cidr_whitelist: None,
  };
  // Narrowing, and what grants nothing, from the stale session.
  for (case, update) in [
    (
      "disable",
      UpdateUser {
        enabled: Some(false),
        ..update_user()
      },
    ),
    (
      "whitelist",
      UpdateUser {
        cidr_whitelist: Some(vec![String::from("10.0.0.0/8")]),
        ..update_user()
      },
    ),
    (
      "narrower",
      UpdateUser {
        cidr_whitelist: Some(vec![String::from("10.1.0.0/16")]),
        ..update_user()
      },
    ),
    (
      "groups",
      UpdateUser {
        groups: Some(vec![String::from("rl-group")]),
        ..update_user()
      },
    ),
    (
      "rename",
      UpdateUser {
        username: Some(String::from("rl-target-renamed")),
        ..update_user()
      },
    ),
  ] {
    passes(
      &format!("UpdateUser {case}"),
      update.resolve(&stale).await,
    );
  }
  for (case, update) in [
    (
      "enable",
      UpdateUser {
        enabled: Some(true),
        ..update_user()
      },
    ),
    (
      "admin",
      UpdateUser {
        admin: Some(true),
        ..update_user()
      },
    ),
    (
      "another network",
      UpdateUser {
        cidr_whitelist: Some(vec![String::from("192.168.0.0/16")]),
        ..update_user()
      },
    ),
    (
      "every network",
      UpdateUser {
        cidr_whitelist: Some(Vec::new()),
        ..update_user()
      },
    ),
  ] {
    reauthenticate(
      &format!("UpdateUser {case}"),
      update.resolve(&stale).await,
    );
  }
  passes(
    "UpdateUser enable, fresh",
    UpdateUser {
      enabled: Some(true),
      ..update_user()
    }
    .resolve(&fresh)
    .await,
  );
  // Whitelists read as requests are checked against them
  // (mogh_request_ip's whitelist_widened): an IPv4-mapped entry is
  // the IPv4 network it lets in, which an IPv6 only whitelist
  // doesn't hold, and a stored whitelist with an entry which doesn't
  // parse lets nothing in, so any new one widens it.
  let whitelist = |entries: &[&str]| UpdateUser {
    cidr_whitelist: Some(
      entries.iter().map(|entry| entry.to_string()).collect(),
    ),
    ..update_user()
  };
  passes(
    "UpdateUser IPv6 only, fresh",
    whitelist(&["::/0"]).resolve(&fresh).await,
  );
  reauthenticate(
    "UpdateUser IPv4-mapped over IPv6 only",
    whitelist(&["::ffff:10.0.0.0/104"]).resolve(&stale).await,
  );
  sqlx::query(
    "UPDATE users SET cidr_whitelist = ARRAY['10.0.0.0/8', 'nope'] \
     WHERE id = $1",
  )
  .bind(crate::db::sql::parse_id::<UserId>(&target.id.0).unwrap())
  .execute(crate::db::pool())
  .await
  .unwrap();
  reauthenticate(
    "UpdateUser over a whitelist which doesn't parse",
    whitelist(&["10.1.0.0/16"]).resolve(&stale).await,
  );
  passes(
    "UpdateUser over a whitelist which doesn't parse, fresh",
    whitelist(&["10.1.0.0/16"]).resolve(&fresh).await,
  );
  // The caller's own whitelist: narrowing, then widening it back.
  let own_whitelist = |list: Vec<String>| UpdateUser {
    id: caller_id.clone(),
    cidr_whitelist: Some(list),
    ..update_user()
  };
  passes(
    "own whitelist narrowed",
    own_whitelist(vec![String::from("10.0.0.0/8")])
      .resolve(&stale)
      .await,
  );
  reauthenticate(
    "own whitelist emptied",
    own_whitelist(Vec::new()).resolve(&stale).await,
  );
  passes(
    "own whitelist emptied, fresh",
    own_whitelist(Vec::new()).resolve(&fresh).await,
  );

  // Api keys and signing keys: enabling one again, widening its
  // whitelist; narrowing open.
  let api_key = query::api_key::create_api_key(
    query::api_key::CreateApiKeyQuery {
      user: caller_id.clone(),
      name: String::from("rl-api-key"),
      key: String::from("K_rl_api_key_K"),
      secret: String::from("bcrypt-hash"),
      enabled: false,
      expires_at: None,
      cidr_whitelist: vec![String::from("10.0.0.0/8")],
    },
  )
  .await
  .unwrap();
  let update_key =
    |enabled: Option<bool>, cidr_whitelist: Option<Vec<String>>| {
      UpdateApiKey {
        id: api_key.id.clone(),
        name: None,
        enabled,
        cidr_whitelist,
      }
    };
  reauthenticate(
    "UpdateApiKey enable",
    update_key(Some(true), None).resolve(&stale).await,
  );
  reauthenticate(
    "UpdateApiKey every network",
    update_key(None, Some(Vec::new())).resolve(&stale).await,
  );
  passes(
    "UpdateApiKey narrower",
    update_key(None, Some(vec![String::from("10.2.0.0/16")]))
      .resolve(&stale)
      .await,
  );
  passes(
    "UpdateApiKey disable",
    update_key(Some(false), None).resolve(&stale).await,
  );
  passes(
    "UpdateApiKey enable, api key",
    update_key(Some(true), Some(Vec::new()))
      .resolve(&automation)
      .await,
  );
  let signing_key = query::signing_key::create_signing_key(
    query::signing_key::CreateSigningKeyQuery {
      user: caller_id.clone(),
      name: String::from("rl-signing-key"),
      public_key: test_public_key("rl-signing-key"),
      post_quantum: None,
      enabled: false,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();
  let update_signing = |enabled| UpdateSigningKey {
    id: signing_key.id.clone(),
    name: None,
    enabled,
    cidr_whitelist: None,
  };
  reauthenticate(
    "UpdateSigningKey enable",
    update_signing(Some(true)).resolve(&stale).await,
  );
  passes(
    "UpdateSigningKey enable, fresh",
    update_signing(Some(true)).resolve(&fresh).await,
  );

  // Onboarding keys, devices and recovery keys: the credentials.
  let onboarding_key = |name: &str| CreateOnboardingKey {
    name: String::from(name),
    private_key: None,
    enabled: true,
    expires: 0,
    device_key_max_age_secs: 0,
    groups: None,
    cidr_whitelist: None,
    device_delete_after_disconnect_secs: 0,
    issuer_id: None,
    rule_id: None,
  };
  reauthenticate(
    "CreateOnboardingKey",
    onboarding_key("rl-obk-stale").resolve(&stale).await,
  );
  let created = passes(
    "CreateOnboardingKey, fresh",
    onboarding_key("rl-obk").resolve(&fresh).await,
  )
  .created;
  let update_onboarding =
    |name: Option<&str>, public_key| UpdateOnboardingKey {
      id: created.id.clone(),
      name: name.map(String::from),
      public_key,
      enabled: None,
      groups: None,
      cidr_whitelist: None,
      device_key_max_age_secs: None,
      device_delete_after_disconnect_secs: None,
      issuer_id: None,
      rule_id: None,
    };
  reauthenticate(
    "UpdateOnboardingKey public key",
    update_onboarding(None, Some(test_public_key("rl-obk-new")))
      .resolve(&stale)
      .await,
  );
  passes(
    "UpdateOnboardingKey rename",
    update_onboarding(Some("rl-obk-renamed"), None)
      .resolve(&stale)
      .await,
  );
  let device = |name: &str, key: &str| CreateDevice {
    name: String::from(name),
    public_keys: vec![test_public_key(key)],
    enabled: true,
    groups: Vec::new(),
    cidr_whitelist: Vec::new(),
    key_max_age_secs: 0,
    delete_after_disconnect_secs: 0,
  };
  reauthenticate(
    "CreateDevice",
    device("rl-device-stale", "rl-device-stale")
      .resolve(&stale)
      .await,
  );
  // A device without a key is no credential: the recovery key
  // giving it its first asks for the login (below).
  let keyless = passes(
    "CreateDevice without a key",
    CreateDevice {
      public_keys: Vec::new(),
      ..device("rl-device-keyless", "rl-device-keyless")
    }
    .resolve(&stale)
    .await,
  );
  assert!(keyless.public_keys.is_empty());
  query::device::delete_device(keyless.id.0).await.unwrap();
  let device = passes(
    "CreateDevice, fresh",
    device("rl-device", "rl-device").resolve(&fresh).await,
  );
  let update_device =
    |name: Option<&str>, public_keys| UpdateDevice {
      id: device.id.clone(),
      name: name.map(String::from),
      public_keys,
      enabled: None,
      groups: None,
      cidr_whitelist: None,
      key_max_age_secs: None,
      delete_after_disconnect_secs: None,
    };
  reauthenticate(
    "UpdateDevice public keys",
    update_device(None, Some(vec![test_public_key("rl-device-new")]))
      .resolve(&stale)
      .await,
  );
  passes(
    "UpdateDevice rename",
    update_device(Some("rl-device-renamed"), None)
      .resolve(&stale)
      .await,
  );
  let recovery = || CreateRecoveryKey {
    device: device.id.clone(),
    expires: 0,
  };
  reauthenticate(
    "CreateRecoveryKey",
    recovery().resolve(&stale).await,
  );
  passes(
    "CreateRecoveryKey, fresh",
    recovery().resolve(&fresh).await,
  );
}
