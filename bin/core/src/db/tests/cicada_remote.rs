//! The Cicada provider kinds (another Cicada Core) against a real
//! remote: this process's own api, served over http on a loopback
//! port, reached by the async client exactly as another Core would
//! be. The remote and the local Core share one database, so remote
//! fixtures (the remote user, its grants, the environments and
//! filesystems it sources) and local ones (providers, mappings,
//! mirrors) are told apart by name. Provider rows go through the
//! query layer: their create handlers verify the remote first, and
//! refuse one that is this Core itself.
//!
//! The auth failure cases come last, and few: every request comes
//! from 127.0.0.1, one budget of the remote's per-ip auth limiter
//! (5 failures per 15s).

use std::{
  collections::{BTreeMap, HashMap},
  net::SocketAddr,
  time::{Duration, Instant},
};

use cicada_client::{
  api::{
    read::{
      GetEnvironmentEnvFile, GetEnvironmentSecrets,
      GetEnvironmentsFingerprint, GetNode, GetProvider, UnwrapKey,
      WrapKey,
    },
    write::{
      CreateEncryptionKey, CreateFilesystem, CreateNode,
      CreateSecretMapping, DeleteEncryptionKey, DeleteNode,
      RefreshFilesystem, RestoreEncryptionKey, TestProvider,
      TestSecretMapping, UpdateEnvironmentEnvFile, UpdateFilesystem,
      UpdateNode, UpdateNodeData,
    },
  },
  entities::{
    InterpolationMode,
    encryption_key::{EncryptionKeyId, EncryptionKeyKind},
    filesystem::{FilesystemId, FilesystemRecord},
    log::LogTargetKind,
    node::{NodeEntity, NodeListItem},
    policy::PolicyId,
    provider::{ProviderId, ProviderKind, ProviderRecord},
    secret_mapping::SecretMappingMode,
  },
};
use mogh_error::StatusCode;
use mogh_resolver::Resolve as _;

use super::*;
use crate::{
  api::write::WriteArgs,
  auth::middleware::Client,
  clients::{KeyCredential, ProviderCredential},
  db::{
    query::{
      filesystem::SourceChange, filesystem_source as fs_source,
      provider as fp, provider as kprov, provider as sp,
      secret_mapping as sm,
    },
    sql::{id_uuid, new_id},
  },
};

/// The remote user's api key and its secret.
const REMOTE_KEY: &str = "K_crs_remote_K";
const REMOTE_SECRET: &str = "S_crs_remote_secret_S";

/// Where a provider's credential is stored.
enum Credential<'a> {
  /// Envelope encrypted on the row.
  Inline(&'a str),
  /// A file on the Core host (`token_path`).
  File(&'a str),
}

/// The remote user's policy: read grants only, added to as the
/// cases source more.
struct Grants {
  policy: PolicyId,
  filesystems: Vec<FilesystemId>,
  environments: Vec<EnvironmentId>,
}

impl Grants {
  async fn environment(&mut self, id: &EnvironmentId) {
    self.environments.push(id.clone());
    self.update().await;
  }

  async fn filesystem(&mut self, id: &FilesystemId) {
    self.filesystems.push(id.clone());
    self.update().await;
  }

  async fn update(&self) {
    query::policy::update_policy(UpdatePolicy {
      id: self.policy.clone(),
      name: None,
      enabled: None,
      groups: None,
      roles: None,
      capabilities: None,
      environments: scope(Some(self.environments.clone())),
      filesystems: scope(Some(self.filesystems.clone())),
      encryption_keys: None,
      providers: Default::default(),
      managed_groups: Default::default(),
    })
    .await
    .unwrap();
  }
}

/// A file under the system temp dir holding `contents` (a
/// credential file, `token_path`).
fn credential_file(name: &str, contents: &str) -> String {
  let path = std::env::temp_dir()
    .join(format!("cicada-crs-{}-{name}", uuid::Uuid::new_v4()));
  std::fs::write(&path, contents).unwrap();
  path.to_string_lossy().to_string()
}

async fn keyed_environment(
  name: &str,
  parent: Option<&EnvironmentId>,
  key: &EncryptionKeyId,
) -> EnvironmentId {
  query::environment::create_environment(CreateEnvironment {
    checkpoint_retention: None,
    parent: parent.cloned(),
    name: String::from(name),
    description: String::new(),
    encryption_key: Some(key.clone()),
  })
  .await
  .unwrap()
  .id
}

/// Write the environment's secrets (the listed ones; others stay).
async fn set_secrets(
  admin: &WriteArgs,
  environment: &EnvironmentId,
  env_file: &str,
) {
  UpdateEnvironmentEnvFile {
    environment: environment.clone(),
    env_file: String::from(env_file),
    delete_unlisted: false,
  }
  .resolve(admin)
  .await
  .unwrap();
}

/// A Cicada secret provider row (as the create would store it,
/// without its verification), reusing nothing (`cache_ttl_secs`
/// 0): every read reaches the remote.
async fn secret_provider(
  name: &str,
  endpoint: &str,
  credential_id: Option<&str>,
  credential: Credential<'_>,
  key: &EncryptionKeyId,
) -> ProviderRecord {
  cached_secret_provider(
    name,
    endpoint,
    credential_id,
    credential,
    key,
    0,
  )
  .await
}

/// [secret_provider], with its reads cached for `cache_ttl_secs`.
async fn cached_secret_provider(
  name: &str,
  endpoint: &str,
  credential_id: Option<&str>,
  credential: Credential<'_>,
  key: &EncryptionKeyId,
  cache_ttl_secs: i64,
) -> ProviderRecord {
  let id = new_id();
  let (token_path, encryption_key, credential) = match credential {
    Credential::Inline(credential) => (
      None,
      Some(id_uuid(key).unwrap()),
      Some(
        crate::encryption::encrypt_data(
          &key.0,
          &inline_token(credential),
          &ProviderId::from_u128(id.as_u128()).0,
        )
        .await
        .unwrap(),
      ),
    ),
    Credential::File(path) => (Some(String::from(path)), None, None),
  };
  sp::create_provider(sp::CreateProviderQuery {
    kms_id: None,
    certificate_path: None,
    certificate_key_path: None,
    poll_interval_secs: 300,
    id,
    name: String::from(name),
    kind: ProviderKind::Cicada,
    endpoint: String::from(endpoint),
    auth_endpoint: None,
    credential_id: credential_id.map(String::from),
    token_path,
    encryption_key,
    credential,
    cache_ttl_secs,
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

/// A Cicada filesystem provider row, see [secret_provider]. Plain
/// http here, which the handlers allow for every Cicada provider
/// kind (with a warning).
async fn filesystem_provider(
  name: &str,
  endpoint: &str,
  credential_id: Option<&str>,
  credential: Credential<'_>,
  key: &EncryptionKeyId,
) -> ProviderRecord {
  let id = new_id();
  let (token_path, encryption_key, credential) = match credential {
    Credential::Inline(credential) => (
      None,
      Some(id_uuid(key).unwrap()),
      Some(
        crate::encryption::encrypt_data(
          &key.0,
          &inline_token(credential),
          &ProviderId::from_u128(id.as_u128()).0,
        )
        .await
        .unwrap(),
      ),
    ),
    Credential::File(path) => (Some(String::from(path)), None, None),
  };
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
    credential_id: credential_id.map(String::from),
    id,
    name: String::from(name),
    kind: ProviderKind::Cicada,
    endpoint: String::from(endpoint),
    poll_interval_secs: 0,
    token_path,
    encryption_key,
    credential,
    jwt_path: None,
  })
  .await
  .unwrap()
}

/// A Cicada secret mapping row (its create handler would verify
/// it against the remote).
async fn mapping_row(
  name: &str,
  environment: &EnvironmentId,
  provider: &ProviderId,
  path: &str,
) {
  sm::create_secret_mapping(sm::CreateSecretMappingQuery {
    id: new_id(),
    name: String::from(name),
    environment: id_uuid(environment).unwrap(),
    provider: id_uuid(provider).unwrap(),
    position: 0,
    mode: SecretMappingMode::Map,
    path: String::from(path),
    field: None,
  })
  .await
  .unwrap();
}

/// The served (name, value) pairs of an environment.
async fn secrets(
  client: &Client,
  environment: &str,
  local_only: bool,
) -> mogh_error::Result<Vec<(String, String)>> {
  GetEnvironmentSecrets {
    environments: vec![String::from(environment)],
    local_only,
    keys: Vec::new(),
  }
  .resolve(&read_args(client.clone()))
  .await
  .map(|entries| {
    entries
      .into_iter()
      .map(|entry| (entry.name, entry.value))
      .collect()
  })
}

fn pairs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
  pairs
    .iter()
    .map(|(name, value)| (String::from(*name), String::from(*value)))
    .collect()
}

async fn fingerprint(
  client: &Client,
  environment: &str,
) -> cicada_client::api::read::GetEnvironmentsFingerprintResponse {
  keyed_fingerprint(client, environment, &[]).await
}

async fn keyed_fingerprint(
  client: &Client,
  environment: &str,
  keys: &[&str],
) -> cicada_client::api::read::GetEnvironmentsFingerprintResponse {
  GetEnvironmentsFingerprint {
    environments: vec![String::from(environment)],
    keys: keys.iter().map(|key| key.to_string()).collect(),
  }
  .resolve(&read_args(client.clone()))
  .await
  .unwrap()
}

#[allow(clippy::too_many_arguments)]
async fn create_node(
  admin: &WriteArgs,
  filesystem: &FilesystemId,
  parent: u64,
  name: &str,
  kind: NodeKind,
  perm: Option<u16>,
  interpolation: Option<InterpolationMode>,
  data: Option<&str>,
) -> NodeEntity {
  CreateNode {
    checkpoint_retention: None,
    filesystem: filesystem.clone(),
    parent,
    name: String::from(name),
    perm,
    kind,
    checkpointing: None,
    interpolation,
    data: data.map(String::from),
    checkpoint: None,
    checkpoint_name: None,
    checkpoint_description: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(admin)
  .await
  .unwrap()
}

async fn file(
  admin: &WriteArgs,
  filesystem: &FilesystemId,
  parent: u64,
  name: &str,
  data: &str,
) -> NodeEntity {
  create_node(
    admin,
    filesystem,
    parent,
    name,
    NodeKind::File,
    None,
    None,
    Some(data),
  )
  .await
}

async fn edit(admin: &WriteArgs, node: &NodeId, data: &str) {
  UpdateNodeData {
    id: node.clone(),
    data: String::from(data),
    checkpoint: None,
    checkpoint_name: None,
    checkpoint_description: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(admin)
  .await
  .unwrap();
}

async fn delete(admin: &WriteArgs, node: &NodeId) {
  DeleteNode {
    id: node.clone(),
    move_children: None,
    interpolated: false,
    environments: Vec::new(),
  }
  .resolve(admin)
  .await
  .unwrap();
}

/// The active nodes of a filesystem, by path.
async fn tree(
  filesystem: &FilesystemId,
) -> BTreeMap<String, NodeListItem> {
  let nodes = query::node::list_filesystem_nodes(filesystem)
    .await
    .unwrap();
  let by_inode = nodes
    .iter()
    .map(|node| (node.inode, node))
    .collect::<HashMap<_, _>>();
  nodes
    .iter()
    .map(|node| {
      let mut segments = vec![node.name.clone()];
      let mut parent = node.parent;
      while parent != 1 {
        let ancestor = by_inode[&parent];
        segments.push(ancestor.name.clone());
        parent = ancestor.parent;
      }
      segments.reverse();
      (segments.join("/"), node.clone())
    })
    .collect()
}

fn paths(tree: &BTreeMap<String, NodeListItem>) -> Vec<&str> {
  tree.keys().map(String::as_str).collect()
}

/// Each active node's last write and marker, by path: what a sync
/// changes when it writes.
async fn writes(
  filesystem: &FilesystemId,
) -> BTreeMap<String, (chrono::DateTime<chrono::Utc>, Option<String>)>
{
  tree(filesystem)
    .await
    .into_iter()
    .map(|(path, node)| (path, (node.updated_at, node.synced_oid)))
    .collect()
}

/// A node's content: stored, or interpolated against the
/// environments.
async fn content(
  client: &Client,
  node: &NodeId,
  environments: Option<&[&str]>,
) -> String {
  GetNode {
    id: node.clone(),
    interpolated: environments.is_some(),
    environments: environments
      .unwrap_or_default()
      .iter()
      .map(|environment| String::from(*environment))
      .collect(),
  }
  .resolve(&read_args(client.clone()))
  .await
  .unwrap()
  .data
  .unwrap_or_default()
}

async fn refresh(
  admin: &WriteArgs,
  filesystem: &FilesystemId,
) -> mogh_error::Result<FilesystemRecord> {
  RefreshFilesystem {
    id: filesystem.clone(),
  }
  .resolve(admin)
  .await
}

/// A Cicada sync stamp: `{64 hex digest}@{remote filesystem id}`,
/// plus `#{fingerprint}` for rendered contents.
fn assert_stamp(
  record: &FilesystemRecord,
  remote: &FilesystemId,
  rendered: bool,
) {
  let stamp = record.synced_commit.as_deref().expect("synced");
  let (digest, rest) = stamp.split_once('@').expect(stamp);
  assert_eq!(digest.len(), 64, "{stamp}");
  assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()), "{stamp}");
  match rest.split_once('#') {
    Some((fs, fingerprint)) => {
      assert!(rendered, "{stamp}");
      assert_eq!(fs, remote.0);
      assert!(!fingerprint.is_empty());
    }
    None => {
      assert!(!rendered, "{stamp}");
      assert_eq!(rest, remote.0);
    }
  }
}

fn update_fs(id: &FilesystemId) -> UpdateFilesystem {
  UpdateFilesystem {
    checkpoint_retention: None,
    clear_checkpoint_retention: None,
    source_environments: None,
    id: id.clone(),
    name: None,
    checkpointing: None,
    interpolation: None,
    encryption_key: None,
    provider: None,
    repo: None,
    git_ref: None,
    subpath: None,
    clear_source: None,
  }
}

fn sourced(
  name: &str,
  provider: &ProviderId,
  repo: &str,
  key: &EncryptionKeyId,
) -> CreateFilesystem {
  CreateFilesystem {
    provider: Some(provider.clone()),
    repo: Some(String::from(repo)),
    encryption_key: Some(key.clone()),
    ..filesystem_body(name)
  }
}

fn bad_request<T>(result: mogh_error::Result<T>, expected: &str) {
  match result {
    Ok(_) => panic!("must be refused: {expected}"),
    Err(e) => {
      let message = format!("{:#}", e.error);
      assert_eq!(e.status, StatusCode::BAD_REQUEST, "{message}");
      assert!(message.contains(expected), "{expected}: {message}");
    }
  }
}

pub(super) async fn cicada_remote_suite() {
  // ==== the remote Core: this one, over real http ====
  let listener =
    tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
  let endpoint = format!("http://{}", listener.local_addr().unwrap());
  // Requests signed for it are for this Core (`extra_hosts`).
  crate::auth::test_hosts::add(endpoint.clone());
  // Asked who it is without a credential (`/id`), it answers as
  // another Core does: with an id of its own. A probe ends there
  // for this Core's own id, before it presents its credential, and
  // the cases below are about what follows: the credential, then
  // what the remote says of itself to who authenticated.
  let remote_id = crate::config::random_core_id();
  // And on the chain of Cores a request carries (the loop guard's
  // `x-cicada-via`), this Core's own id is the other Core's: as
  // sent, the requests would have this Core refuse itself.
  let via_as_other = {
    let remote_id = remote_id.clone();
    move |mut req: axum::extract::Request| {
      let remote_id = remote_id.clone();
      async move {
        use crate::clients::cicada::VIA_HEADER;
        let via = req
          .headers()
          .get(VIA_HEADER)
          .and_then(|via| via.to_str().ok())
          .map(|via| {
            via.replace(crate::config::core_id(), &remote_id)
          });
        if let Some(via) = via {
          req.headers_mut().insert(VIA_HEADER, via.parse().unwrap());
        }
        req
      }
    }
  };
  let remote = axum::Router::new()
    .route(
      "/id",
      axum::routing::get(move || {
        let id = remote_id.clone();
        async move { id }
      }),
    )
    .fallback_service(crate::api::app())
    .layer(axum::middleware::map_request(via_as_other));
  let server = tokio::spawn(async move {
    axum::serve(
      listener,
      remote.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .unwrap()
  });

  let admin_client = user_client("crs-admin", true, Vec::new()).await;
  let admin = write_args(admin_client.clone());
  let key = seeded_memory_key("crs-key", 161).await;

  // A dedicated non-admin remote user, in its own group, holding an
  // api key and a signing key, and read grants only.
  let remote_user = query::user::create_user(CreateUser {
    username: String::from("crs-remote-user"),
    password: None,
    avatar: None,
    enabled: true,
    groups: Some(vec![String::from("crs-remote-group")]),
    admin: Some(false),
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  query::api_key::create_api_key(query::api_key::CreateApiKeyQuery {
    user: remote_user.id.clone(),
    name: String::from("crs-remote-key"),
    key: String::from(REMOTE_KEY),
    secret: bcrypt::hash(REMOTE_SECRET, 4).unwrap(),
    enabled: true,
    expires_at: None,
    cidr_whitelist: Vec::new(),
  })
  .await
  .unwrap();
  let signing =
    mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Signature)
      .unwrap();
  query::signing_key::create_signing_key(
    query::signing_key::CreateSigningKeyQuery {
      user: remote_user.id.clone(),
      name: String::from("crs-remote-signing"),
      public_key: signing.public.as_str().to_string(),
      post_quantum: None,
      enabled: true,
      expires_at: None,
      cidr_whitelist: Vec::new(),
    },
  )
  .await
  .unwrap();
  // The key file of signing key mode providers, as PEM.
  let signing_file =
    credential_file("signing", &signing.private.as_pem());
  let policy = query::policy::create_policy(CreatePolicy {
    name: String::from("crs-remote-policy"),
    enabled: true,
    groups: Some(vec![String::from("crs-remote-group")]),
    // Reaching nothing until the grants below give it scopes.
    roles: Some(vec![String::from("reader")]),
    capabilities: None,
    environments: Some(Vec::new()),
    filesystems: Some(Vec::new()),
    encryption_keys: None,
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  let mut grants = Grants {
    policy: policy.id,
    filesystems: Vec::new(),
    environments: Vec::new(),
  };

  let fixtures = remote_secrets(
    &admin,
    &admin_client,
    &endpoint,
    &key.id,
    &signing_file,
    &mut grants,
  )
  .await;
  remote_filesystems(
    &admin,
    &admin_client,
    &endpoint,
    &key.id,
    &signing_file,
    &fixtures.remote_prod,
    &mut grants,
  )
  .await;
  let remote_client = Client::User(
    query::user::get_user_entity(remote_user.id.0.clone())
      .await
      .unwrap(),
  );
  remote_kms(&admin, &remote_client, &endpoint, &key.id).await;

  // ==== auth failures: last, few (one limiter budget) ====

  // A wrong api secret: the remote refuses the mint (a counted
  // failure), and the provider backs off (no second one).
  let wrong = secret_provider(
    "crs-sp-wrong",
    &endpoint,
    Some(REMOTE_KEY),
    Credential::Inline("S_crs_wrong_secret_S"),
    &key.id,
  )
  .await;
  let wrong_env =
    keyed_environment("crs-local-wrong", None, &key.id).await;
  mapping_row(
    "crs-map-wrong",
    &wrong_env,
    &wrong.id,
    "crs-remote/prod",
  )
  .await;
  let error = secrets(&admin_client, "crs-local-wrong", false)
    .await
    .expect_err("a wrong api secret");
  let message = format!("{:#}", error.error);
  assert!(message.contains("refused the api key"), "{message}");
  assert!(!message.contains("S_crs_wrong_secret_S"), "{message}");
  let error = secrets(&admin_client, "crs-local-wrong", false)
    .await
    .expect_err("backed off");
  let message = format!("{:#}", error.error);
  assert!(message.contains("refused this credential"), "{message}");

  // A signing key the remote does not know: refused (counted), then
  // backed off.
  let unknown =
    mogh_pki::EncodedKeyPair::generate(mogh_pki::PkiKind::Signature)
      .unwrap();
  let unknown_sp = secret_provider(
    "crs-sp-unknown",
    &endpoint,
    None,
    Credential::Inline(unknown.private.as_str()),
    &key.id,
  )
  .await;
  let unknown_env =
    keyed_environment("crs-local-unknown", None, &key.id).await;
  mapping_row(
    "crs-map-unknown",
    &unknown_env,
    &unknown_sp.id,
    "crs-remote/prod",
  )
  .await;
  let error = secrets(&admin_client, "crs-local-unknown", false)
    .await
    .expect_err("an unknown signing key");
  let message = format!("{:#}", error.error);
  assert!(message.contains("refused the signing key"), "{message}");
  let error = secrets(&admin_client, "crs-local-unknown", false)
    .await
    .expect_err("backed off");
  let message = format!("{:#}", error.error);
  assert!(message.contains("refused this credential"), "{message}");

  // A disabled remote user: the provider's Test fails, saying so
  // (its cached token is refused with 403 "User is not enabled").
  query::user::update_user(UpdateUser {
    id: remote_user.id.clone(),
    username: None,
    enabled: Some(false),
    groups: None,
    admin: None,
    cidr_whitelist: None,
  })
  .await
  .unwrap();
  let error = TestProvider {
    id: fixtures.api.clone(),
  }
  .resolve(&admin)
  .await
  .expect_err("a disabled remote user");
  let message = format!("{:#}", error.error);
  assert!(
    message.contains("remote user of this credential is disabled"),
    "{message}"
  );

  server.abort();
  std::fs::remove_file(signing_file).unwrap();
}

/// Cicada as a KMS: the WrapKey / UnwrapKey api against flagged
/// keys (the users granted the key, every call audited), and a
/// Cicada key provider whose External keys wrap their master key
/// at the remote and load by unwrapping it there.
async fn remote_kms(
  admin: &WriteArgs,
  remote_client: &Client,
  endpoint: &str,
  bootstrap: &EncryptionKeyId,
) {
  let super_admin = write_args(admin_client("crs-kms-super").await);
  // A real (Database kind) key holding the flag: wraps must
  // decrypt after a restart, so the seeded fixtures (fake
  // verification triples) do not do here.
  let kms_key = CreateEncryptionKey {
    name: String::from("crs-kms-key"),
    kind: EncryptionKeyKind::Database,
    key: None,
    path: None,
    provider: None,
    key_id: None,
    default: false,
    app: false,
    kms: true,
    cipher: None,
    parts: Vec::new(),
  }
  .resolve(&super_admin)
  .await
  .unwrap();
  assert!(kms_key.kms);

  // ==== the api, resolver level (the remote user) ====
  let reader = read_args(remote_client.clone());
  let wrap = |key: &str, plaintext: &str, context: &str| WrapKey {
    key: String::from(key),
    plaintext: String::from(plaintext),
    context: String::from(context),
  };
  let unwrap = |key: &str, blob: &str, context: &str| UnwrapKey {
    key: String::from(key),
    blob: String::from(blob),
    context: String::from(context),
  };
  let material = data_encoding::BASE64.encode(&[7u8; 32]);
  // The flag alone opens nothing: the remote user needs a grant on
  // the key (a policy here; a group of the key's name would do).
  let refused = wrap("crs-kms-key", &material, "")
    .resolve(&reader)
    .await
    .expect_err("an ungranted user");
  assert_eq!(refused.status, StatusCode::FORBIDDEN);
  let Client::User(remote_user) = remote_client else {
    panic!("the remote client is a user");
  };
  let kms_policy = query::policy::create_policy(CreatePolicy {
    name: String::from("crs-kms-policy"),
    enabled: true,
    groups: Some(remote_user.groups.clone()),
    roles: None,
    capabilities: Some(vec![Capability::EncryptionKeyWrap]),
    environments: None,
    filesystems: None,
    encryption_keys: scope(Some(vec![kms_key.id.clone()])),
    providers: Default::default(),
    managed_groups: Default::default(),
  })
  .await
  .unwrap();
  // Wrap by name, unwrap by id.
  let wrapped = wrap("crs-kms-key", &material, "")
    .resolve(&reader)
    .await
    .unwrap();
  assert!(wrapped.blob.starts_with("ck1:"), "{}", wrapped.blob);
  let unwrapped = unwrap(&kms_key.id.0, &wrapped.blob, "")
    .resolve(&reader)
    .await
    .unwrap();
  assert_eq!(unwrapped.plaintext, material);

  // The context binds the blob: only the same one unwraps it.
  let bound = wrap(&kms_key.id.0, &material, "tenant-a")
    .resolve(&reader)
    .await
    .unwrap();
  bad_request(
    unwrap(&kms_key.id.0, &bound.blob, "")
      .resolve(&reader)
      .await,
    "does not unwrap",
  );
  let round = unwrap(&kms_key.id.0, &bound.blob, "tenant-a")
    .resolve(&reader)
    .await
    .unwrap();
  assert_eq!(round.plaintext, material);

  // Input rules: base64 plaintext up to 512 bytes, context up to
  // 256, and only well-formed blobs are parsed.
  bad_request(
    wrap(&kms_key.id.0, "!!!not base64", "")
      .resolve(&reader)
      .await,
    "standard base64",
  );
  bad_request(
    wrap(
      &kms_key.id.0,
      &data_encoding::BASE64.encode(&[0u8; 513]),
      "",
    )
    .resolve(&reader)
    .await,
    "key material, not bulk data",
  );
  bad_request(
    wrap(&kms_key.id.0, &material, &"c".repeat(257))
      .resolve(&reader)
      .await,
    "at most 256",
  );
  bad_request(
    unwrap(&kms_key.id.0, "ck1:!!!", "").resolve(&reader).await,
    "Not a WrapKey blob",
  );

  // Gates: an unflagged key is 403 (a grant on it first: the remote
  // user is scoped to its grants, so an ungranted key, flagged or
  // not, is the same 403), an unknown reference is that 403 to the
  // remote user and 404 to an admin (no existence oracle for a
  // scoped user), an archived key 409 by id (and by name the same
  // 403 / 404: names address active keys) — and the restore
  // resumes service.
  let admin_reader = read_args(admin.client.clone());
  let plain = seeded_memory_key("crs-kms-plain", 162).await;
  // Granted too, so its refusals below are the flag's, not the
  // grant's (the key provider part relies on that as well).
  query::policy::update_policy(
    cicada_client::api::write::UpdatePolicy {
      id: kms_policy.id.clone(),
      name: None,
      enabled: None,
      groups: None,
      roles: None,
      capabilities: None,
      environments: None,
      filesystems: None,
      encryption_keys: scope(Some(vec![
        kms_key.id.clone(),
        plain.id.clone(),
      ])),
      providers: Default::default(),
      managed_groups: Default::default(),
    },
  )
  .await
  .unwrap();
  let refused = wrap(&plain.id.0, &material, "")
    .resolve(&reader)
    .await
    .expect_err("an unflagged key");
  assert_eq!(refused.status, StatusCode::FORBIDDEN);
  let refused = wrap(&plain.id.0, &material, "")
    .resolve(&admin_reader)
    .await
    .expect_err("an unflagged key, admin");
  assert_eq!(refused.status, StatusCode::FORBIDDEN);
  let refused = wrap("crs-kms-missing", &material, "")
    .resolve(&reader)
    .await
    .expect_err("an unknown key");
  assert_eq!(refused.status, StatusCode::FORBIDDEN);
  let refused = wrap("crs-kms-missing", &material, "")
    .resolve(&admin_reader)
    .await
    .expect_err("an unknown key, admin");
  assert_eq!(refused.status, StatusCode::NOT_FOUND);
  // Archiving a flagged key is an admin's (it pauses every
  // Core wrapped under it).
  DeleteEncryptionKey {
    id: kms_key.id.clone(),
  }
  .resolve(&super_admin)
  .await
  .unwrap();
  let refused = wrap(&kms_key.id.0, &material, "")
    .resolve(&reader)
    .await
    .expect_err("an archived key by id");
  assert_eq!(refused.status, StatusCode::CONFLICT);
  let refused = wrap("crs-kms-key", &material, "")
    .resolve(&reader)
    .await
    .expect_err("an archived key by name");
  assert_eq!(refused.status, StatusCode::FORBIDDEN);
  let refused = wrap("crs-kms-key", &material, "")
    .resolve(&admin_reader)
    .await
    .expect_err("an archived key by name, admin");
  assert_eq!(refused.status, StatusCode::NOT_FOUND);
  RestoreEncryptionKey {
    id: kms_key.id.clone(),
  }
  .resolve(admin)
  .await
  .unwrap();
  wrap(&kms_key.id.0, &material, "")
    .resolve(&reader)
    .await
    .unwrap();

  // ==== over the api: audited against the key ====
  let remote = crate::clients::cicada::RemoteCicada::candidate(
    endpoint,
    Some(REMOTE_KEY),
    ProviderCredential::Inline(REMOTE_SECRET.into()),
  )
  .unwrap();
  let secret_material = [9u8; 32];
  let blob = remote
    .wrap_key("crs-kms-key", &secret_material)
    .await
    .unwrap();
  let round = remote.unwrap_key(&kms_key.id.0, &blob).await.unwrap();
  assert_eq!(&round[..], &secret_material[..]);
  // A name reference records the name (like the other by-name
  // reads), an id reference the id with the name enriched in.
  let logs = wait_logs("WrapKey", 1).await;
  let log = logs
    .iter()
    .find(|log| log.method == "WrapKey")
    .expect("a WrapKey audit row");
  assert_eq!(log.actor.name, "crs-remote-user");
  let target = log.target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::EncryptionKey);
  assert_eq!(target.name.as_deref(), Some("crs-kms-key"));
  let logs = wait_logs("UnwrapKey", 1).await;
  let target = logs[0].target.as_ref().unwrap();
  assert_eq!(target.kind, LogTargetKind::EncryptionKey);
  assert_eq!(target.id.as_deref(), Some(kms_key.id.0.as_str()));
  assert_eq!(target.name.as_deref(), Some("crs-kms-key"));

  // ==== a Cicada key provider, api key mode ====
  let kp_id = new_id();
  let kp_ref = ProviderId::from_u128(kp_id.as_u128());
  let credential = crate::encryption::encrypt_data(
    &bootstrap.0,
    &serde_json::to_vec(&KeyCredential {
      token: Some(secrecy::SecretString::from(REMOTE_SECRET)),
      certificate: None,
    })
    .unwrap(),
    &kp_ref.0,
  )
  .await
  .unwrap();
  kprov::create_provider(kprov::CreateProviderQuery {
    cache_ttl_secs: 120,
    poll_interval_secs: 300,
    id: kp_id,
    name: String::from("crs-kms-provider"),
    kind: ProviderKind::Cicada,
    endpoint: String::from(endpoint),
    auth_endpoint: None,
    kms_id: None,
    credential_id: Some(String::from(REMOTE_KEY)),
    token_path: None,
    certificate_path: None,
    certificate_key_path: None,
    encryption_key: Some(id_uuid(bootstrap).unwrap()),
    credential: Some(credential),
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
  // The probe refuses this Core's own endpoint (which is also why
  // the row went through the query layer).
  let refused = TestProvider { id: kp_ref.clone() }
    .resolve(admin)
    .await
    .expect_err("the endpoint is this Core");
  let message = format!("{:#}", refused.error);
  assert!(message.contains("this Cicada Core"), "{message}");

  // ==== External keys on the provider ====
  // key_id (the remote key) is required, and wrapping at an
  // unflagged remote key is the remote's 403.
  let external =
    |name: &str, key_id: Option<&str>| CreateEncryptionKey {
      name: String::from(name),
      kind: EncryptionKeyKind::External,
      key: None,
      path: None,
      provider: Some(kp_ref.clone()),
      key_id: key_id.map(String::from),
      default: false,
      app: false,
      kms: false,
      cipher: None,
      parts: Vec::new(),
    };
  bad_request(
    external("crs-ext-none", None).resolve(admin).await,
    "require 'key_id'",
  );
  let refused = external("crs-ext-unflagged", Some("crs-kms-plain"))
    .resolve(admin)
    .await
    .expect_err("an unflagged remote key");
  let message = format!("{:#}", refused.error);
  assert!(message.contains("Failed to wrap"), "{message}");
  assert!(
    message.contains("does not serve the WrapKey"),
    "{message}"
  );

  // A created key wraps at the remote: only the blob rests on the
  // row, and a cold load unwraps and verifies it.
  let ext = external("crs-ext", Some("crs-kms-key"))
    .resolve(admin)
    .await
    .unwrap();
  let row = query::encryption_key::get_encryption_key(&ext.id.0)
    .await
    .unwrap();
  assert!(
    row.key.as_deref().unwrap().starts_with("ck1:"),
    "{:?}",
    row.key
  );
  assert_eq!(row.key_id.as_deref(), Some("crs-kms-key"));
  crate::encryption::encryption_keys().remove(&ext.id.0);
  crate::encryption::encryption_keys()
    .get_or_insert(&ext.id.0)
    .await
    .unwrap();

  // A provided key round-trips exactly (the remote wraps the very
  // key, unlike OvhKms which generates its own).
  let provided = mogh_encryption::Key::generate().to_base64url();
  let ext2 = CreateEncryptionKey {
    key: Some(provided.to_string()),
    ..external("crs-ext-2", Some(&kms_key.id.0))
  }
  .resolve(admin)
  .await
  .unwrap();
  assert_eq!(ext2.key.as_deref(), Some(provided.as_str()));

  // Another key's blob unwraps (same remote key) but fails the
  // verification triple, and the failure is cached.
  let row2 = query::encryption_key::get_encryption_key(&ext2.id.0)
    .await
    .unwrap();
  sqlx::query("UPDATE encryption_keys SET key = $1 WHERE id = $2")
    .bind(row2.key.as_deref().unwrap())
    .bind(id_uuid(&ext.id).unwrap())
    .execute(crate::db::pool())
    .await
    .unwrap();
  crate::encryption::encryption_keys().remove(&ext.id.0);
  let refused = crate::encryption::encryption_keys()
    .get_or_insert(&ext.id.0)
    .await
    .err()
    .expect("another key's blob must fail verification");
  let message = format!("{:#}", refused.error);
  assert!(message.contains("failed verification"), "{message}");
  let refused = crate::encryption::encryption_keys()
    .get_or_insert(&ext.id.0)
    .await
    .err()
    .expect("the failure must be cached");
  let message = format!("{:#}", refused.error);
  assert!(message.contains("not retried"), "{message}");
  // Putting the right blob back heals the key on the next load.
  sqlx::query("UPDATE encryption_keys SET key = $1 WHERE id = $2")
    .bind(row.key.as_deref().unwrap())
    .bind(id_uuid(&ext.id).unwrap())
    .execute(crate::db::pool())
    .await
    .unwrap();
  crate::encryption::encryption_keys().remove(&ext.id.0);
  crate::encryption::encryption_keys()
    .get_or_insert(&ext.id.0)
    .await
    .unwrap();

  query::policy::delete_policy(kms_policy.id).await.unwrap();
}

/// What the later cases reuse of [remote_secrets]: the api key
/// mode provider, and the remote environment it maps.
struct RemoteSecrets {
  api: ProviderId,
  remote_prod: EnvironmentId,
}

/// Cicada secret providers: a mapping serves the remote
/// environment's full resolved view (its ancestors' secrets
/// included) under the local environment's own secrets, in both
/// auth modes; the local fingerprint follows the remote's, and a
/// mapping loop between Cores fails fast on the hop limit, its
/// fingerprint volatile.
async fn remote_secrets(
  admin: &WriteArgs,
  admin_client: &Client,
  endpoint: &str,
  key: &EncryptionKeyId,
  signing_file: &str,
  grants: &mut Grants,
) -> RemoteSecrets {
  // ==== the remote side ====
  let remote_parent =
    keyed_environment("crs-remote", None, key).await;
  let remote_prod =
    keyed_environment("prod", Some(&remote_parent), key).await;
  set_secrets(
    admin,
    &remote_parent,
    "SHARED=from-parent\nDB=parent-db\n",
  )
  .await;
  set_secrets(admin, &remote_prod, "DB=pw\nOTHER=1\n").await;
  // The ancestors come along with the grant.
  grants.environment(&remote_prod).await;

  // ==== the local side ====
  let api = secret_provider(
    "crs-sp-api",
    endpoint,
    Some(REMOTE_KEY),
    Credential::Inline(REMOTE_SECRET),
    key,
  )
  .await;
  let signed = secret_provider(
    "crs-sp-signed",
    endpoint,
    None,
    Credential::File(signing_file),
    key,
  )
  .await;
  let local = keyed_environment("crs-local", None, key).await;
  set_secrets(
    admin,
    &local,
    "LOCAL=l\nOTHER=local-other\nKEEP=kept\n",
  )
  .await;
  let local_signed =
    keyed_environment("crs-local-signed", None, key).await;

  // Through the handler: verified against the remote, the name
  // trimmed, the path stored normalized; by id works too.
  let mapping = CreateSecretMapping {
    name: String::from(" crs-map-api "),
    environment: local.clone(),
    provider: api.id.clone(),
    position: None,
    mode: None,
    path: Some(String::from(" /crs-remote/prod/ ")),
    field: None,
  }
  .resolve(admin)
  .await
  .unwrap();
  assert_eq!(mapping.name, "crs-map-api");
  assert_eq!(mapping.path, "crs-remote/prod");
  assert_eq!(mapping.mode, SecretMappingMode::Map);
  let mapping_signed = CreateSecretMapping {
    name: String::from("crs-map-signed"),
    environment: local_signed.clone(),
    provider: signed.id.clone(),
    position: None,
    mode: None,
    path: Some(remote_prod.0.clone()),
    field: None,
  }
  .resolve(admin)
  .await
  .unwrap();
  for mapping in [&mapping, &mapping_signed] {
    let names = TestSecretMapping {
      id: mapping.id.clone(),
    }
    .resolve(admin)
    .await
    .unwrap()
    .names;
    assert_eq!(names, ["DB", "OTHER", "SHARED"], "{}", mapping.name);
  }
  // A remote environment the remote user cannot read (missing, or
  // not granted) is refused at the create: nothing is stored.
  let mappings =
    sm::count_secret_mappings(None, false).await.unwrap();
  for path in ["crs-missing", "crs-local"] {
    bad_request(
      CreateSecretMapping {
        name: String::from("crs-map-refused"),
        environment: local_signed.clone(),
        provider: api.id.clone(),
        position: None,
        mode: None,
        path: Some(String::from(path)),
        field: None,
      }
      .resolve(admin)
      .await,
      "Secret mapping verification failed",
    );
  }
  assert_eq!(
    sm::count_secret_mappings(None, false).await.unwrap(),
    mappings
  );

  // Served locally, under the local secrets (which outrank the
  // mapping chain within their environment).
  assert_eq!(
    secrets(admin_client, "crs-local", false).await.unwrap(),
    pairs(&[
      ("DB", "pw"),
      ("KEEP", "kept"),
      ("LOCAL", "l"),
      ("OTHER", "local-other"),
      ("SHARED", "from-parent"),
    ])
  );
  assert_eq!(
    secrets(admin_client, "crs-local", true).await.unwrap(),
    pairs(&[
      ("KEEP", "kept"),
      ("LOCAL", "l"),
      ("OTHER", "local-other")
    ])
  );
  assert_eq!(
    secrets(admin_client, "crs-local-signed", false)
      .await
      .unwrap(),
    pairs(&[("DB", "pw"), ("OTHER", "1"), ("SHARED", "from-parent")])
  );
  let env_file = GetEnvironmentEnvFile {
    environments: vec![String::from("crs-local")],
    local_only: false,
    keys: Vec::new(),
  }
  .resolve(&read_args(admin_client.clone()))
  .await
  .unwrap()
  .env_file;
  let exported = crate::env_file::parse(&env_file)
    .unwrap()
    .into_iter()
    .map(|entry| (entry.name, entry.value))
    .collect::<HashMap<_, _>>();
  assert_eq!(exported["DB"], "pw");
  assert_eq!(exported["SHARED"], "from-parent");
  // And interpolated into local files.
  let local_fs = keyed_filesystem("crs-local-fs", key).await;
  let template = file(
    admin,
    &local_fs.id,
    1,
    "app.env",
    "db=[[DB]] shared=[[SHARED]] other=[[OTHER]]\n",
  )
  .await;
  assert_eq!(
    content(admin_client, &template.id, Some(&["crs-local"])).await,
    "db=pw shared=from-parent other=local-other\n"
  );

  // The local fingerprint follows the remote's (no caching:
  // cache_ttl_secs 0), in both auth modes, through an inherited
  // change too.
  let before = fingerprint(admin_client, "crs-local").await;
  let before_signed =
    fingerprint(admin_client, "crs-local-signed").await;
  assert!(!before.volatile && !before_signed.volatile);
  assert_eq!(
    fingerprint(admin_client, "crs-local").await.fingerprint,
    before.fingerprint
  );
  // With keys, a change of another remote secret is not one.
  let shared =
    keyed_fingerprint(admin_client, "crs-local", &["SHARED"]).await;
  let db =
    keyed_fingerprint(admin_client, "crs-local", &["DB"]).await;
  assert!(!shared.volatile && !db.volatile);
  set_secrets(admin, &remote_prod, "DB=pw2\n").await;
  assert_eq!(
    keyed_fingerprint(admin_client, "crs-local", &["SHARED"])
      .await
      .fingerprint,
    shared.fingerprint
  );
  assert_ne!(
    keyed_fingerprint(admin_client, "crs-local", &["DB"])
      .await
      .fingerprint,
    db.fingerprint
  );
  let after = fingerprint(admin_client, "crs-local").await;
  let after_signed =
    fingerprint(admin_client, "crs-local-signed").await;
  assert!(!after.volatile && !after_signed.volatile);
  assert_ne!(after.fingerprint, before.fingerprint);
  assert_ne!(after_signed.fingerprint, before_signed.fingerprint);
  assert!(
    secrets(admin_client, "crs-local-signed", false)
      .await
      .unwrap()
      .contains(&(String::from("DB"), String::from("pw2")))
  );
  set_secrets(admin, &remote_parent, "SHARED=from-parent-2\n").await;
  assert_ne!(
    fingerprint(admin_client, "crs-local").await.fingerprint,
    after.fingerprint
  );
  assert_eq!(
    content(admin_client, &template.id, Some(&["crs-local"])).await,
    "db=pw2 shared=from-parent-2 other=local-other\n"
  );

  // A chain: the remote environment's own mappings come along (its
  // full view), one hop further, and so do their fingerprints.
  let chain_src = keyed_environment("crs-chain-src", None, key).await;
  set_secrets(admin, &chain_src, "SRC=s1\n").await;
  grants.environment(&chain_src).await;
  let chain = keyed_environment("crs-chain", None, key).await;
  set_secrets(admin, &chain, "CHAIN=c\n").await;
  grants.environment(&chain).await;
  mapping_row("crs-map-chain", &chain, &api.id, "crs-chain-src")
    .await;
  let chained = keyed_environment("crs-chained", None, key).await;
  mapping_row("crs-map-chained", &chained, &signed.id, "crs-chain")
    .await;
  assert_eq!(
    secrets(admin_client, "crs-chained", false).await.unwrap(),
    pairs(&[("CHAIN", "c"), ("SRC", "s1")])
  );
  let chained_before = fingerprint(admin_client, "crs-chained").await;
  assert!(!chained_before.volatile);
  set_secrets(admin, &chain_src, "SRC=s2\n").await;
  let chained_after = fingerprint(admin_client, "crs-chained").await;
  assert!(!chained_after.volatile);
  assert_ne!(chained_after.fingerprint, chained_before.fingerprint);
  assert_eq!(
    secrets(admin_client, "crs-chained", false).await.unwrap(),
    pairs(&[("CHAIN", "c"), ("SRC", "s2")])
  );

  // A failing mapping is not asked again on every read: its failure
  // is served from the cache for min(cache_ttl_secs, 30s), until a
  // provider or mapping write invalidates it.
  let cached = cached_secret_provider(
    "crs-sp-cached",
    endpoint,
    Some(REMOTE_KEY),
    Credential::Inline(REMOTE_SECRET),
    key,
    60,
  )
  .await;
  let ungranted = keyed_environment("crs-ungranted", None, key).await;
  set_secrets(admin, &ungranted, "LATE=l\n").await;
  let negative = keyed_environment("crs-negative", None, key).await;
  mapping_row(
    "crs-map-negative",
    &negative,
    &cached.id,
    "crs-ungranted",
  )
  .await;
  let error = secrets(admin_client, "crs-negative", false)
    .await
    .expect_err("not granted to the remote user");
  let message = format!("{:#}", error.error);
  assert!(message.contains("not found or not granted"), "{message}");
  assert!(!message.contains("(cached failure)"), "{message}");
  grants.environment(&ungranted).await;
  let error = secrets(admin_client, "crs-negative", false)
    .await
    .expect_err("the failure, cached");
  let message = format!("{:#}", error.error);
  assert!(message.contains("(cached failure)"), "{message}");
  crate::secret_providers::invalidate_provider(&cached.id).await;
  assert_eq!(
    secrets(admin_client, "crs-negative", false).await.unwrap(),
    pairs(&[("LATE", "l")])
  );

  // A loop: an environment mapping itself through the remote (this
  // same Core, which the server above hides from the chain of ids,
  // so the hop count has to catch it). Every Core on the way adds
  // a hop, the one past the limit is refused: the read fails fast,
  // and the fingerprint is volatile.
  let looped = keyed_environment("crs-loop", None, key).await;
  grants.environment(&looped).await;
  mapping_row("crs-map-loop", &looped, &api.id, "crs-loop").await;
  let started = Instant::now();
  let error = secrets(admin_client, "crs-loop", false)
    .await
    .expect_err("a mapping loop");
  let message = format!("{:#}", error.error);
  assert!(
    message.contains(&format!(
      "exceeds {} hops",
      crate::clients::cicada::MAX_HOPS
    )),
    "{message}"
  );
  assert!(fingerprint(admin_client, "crs-loop").await.volatile);
  assert!(
    started.elapsed() < Duration::from_secs(30),
    "{:?}",
    started.elapsed()
  );

  RemoteSecrets {
    api: api.id,
    remote_prod,
  }
}

/// Cicada filesystem providers: a remote filesystem (or a folder /
/// single file of it) mirrored, raw or rendered by the remote.
async fn remote_filesystems(
  admin: &WriteArgs,
  admin_client: &Client,
  endpoint: &str,
  key: &EncryptionKeyId,
  signing_file: &str,
  remote_prod: &EnvironmentId,
  grants: &mut Grants,
) {
  // ==== the remote filesystem ====
  let remote =
    query::filesystem::create_filesystem(CreateFilesystem {
      interpolation: Some(InterpolationMode::CurlyBrackets),
      encryption_key: Some(key.clone()),
      ..filesystem_body("crs-src")
    })
    .await
    .unwrap();
  grants.filesystem(&remote.id).await;
  let app = create_node(
    admin,
    &remote.id,
    1,
    "app.conf",
    NodeKind::File,
    Some(0o640),
    None,
    Some("db={{DB}} shared={{SHARED}}\n"),
  )
  .await;
  let bin = create_node(
    admin,
    &remote.id,
    1,
    "bin",
    NodeKind::Folder,
    None,
    None,
    None,
  )
  .await;
  create_node(
    admin,
    &remote.id,
    bin.inode,
    "run.sh",
    NodeKind::File,
    Some(0o4755),
    None,
    Some("#!/bin/sh\necho run\n"),
  )
  .await;
  // A literal the remote never interpolates.
  create_node(
    admin,
    &remote.id,
    1,
    "literal.txt",
    NodeKind::File,
    None,
    Some(InterpolationMode::Disabled),
    Some("{{NOT_A_SECRET}}\n"),
  )
  .await;
  // An escaped placeholder: interpolation unescapes it.
  file(admin, &remote.id, 1, "escaped.conf", "lit={{{KEEP}}}\n")
    .await;
  let obsolete =
    file(admin, &remote.id, 1, "obsolete.txt", "going\n").await;
  let conf = create_node(
    admin,
    &remote.id,
    1,
    "conf.d",
    NodeKind::Folder,
    None,
    None,
    None,
  )
  .await;
  let extra =
    file(admin, &remote.id, conf.inode, "extra.conf", "extra\n")
      .await;
  // Empty folders are not mirrored (folders follow the files).
  create_node(
    admin,
    &remote.id,
    1,
    "empty",
    NodeKind::Folder,
    None,
    None,
    None,
  )
  .await;
  let sub = create_node(
    admin,
    &remote.id,
    1,
    "sub",
    NodeKind::Folder,
    None,
    None,
    None,
  )
  .await;
  file(admin, &remote.id, sub.inode, "one.txt", "one\n").await;

  let api = filesystem_provider(
    "crs-fp-api",
    endpoint,
    Some(REMOTE_KEY),
    Credential::Inline(REMOTE_SECRET),
    key,
  )
  .await;
  let signed = filesystem_provider(
    "crs-fp-signed",
    endpoint,
    None,
    Credential::File(signing_file),
    key,
  )
  .await;
  // The remote api key is provider config: redacted for non-admins,
  // like the endpoint.
  let member = listing_user_client("crs-member", Vec::new()).await;
  let redacted = GetProvider { id: api.id.clone() }
    .resolve(&read_args(member))
    .await
    .unwrap();
  assert!(redacted.credential_id.is_none());
  assert!(redacted.endpoint.is_empty());
  let full = GetProvider { id: api.id.clone() }
    .resolve(&read_args(admin_client.clone()))
    .await
    .unwrap();
  assert_eq!(full.credential_id.as_deref(), Some(REMOTE_KEY));

  // ==== raw mirror ====
  let mirror = CreateFilesystem::resolve(
    sourced("crs-mirror", &api.id, "crs-src", key),
    admin,
  )
  .await
  .unwrap();
  assert!(mirror.last_error.is_none(), "{:?}", mirror.last_error);
  assert_stamp(&mirror, &remote.id, false);
  // Interpolates like the remote filesystem, by default.
  assert_eq!(mirror.interpolation, InterpolationMode::CurlyBrackets);
  assert_eq!(
    mirror.link.as_deref(),
    Some(format!("{endpoint}/filesystems/crs-src").as_str())
  );
  let mirrored = tree(&mirror.id).await;
  assert_eq!(
    paths(&mirrored),
    [
      "app.conf",
      "bin",
      "bin/run.sh",
      "conf.d",
      "conf.d/extra.conf",
      "escaped.conf",
      "literal.txt",
      "obsolete.txt",
      "sub",
      "sub/one.txt",
    ]
  );
  // Perms mirrored, masked: no setuid bit reaches a device.
  assert_eq!(mirrored["app.conf"].perm, Some(0o640));
  assert_eq!(mirrored["bin/run.sh"].perm, Some(0o755));
  // The remote's own per-node modes.
  assert_eq!(
    mirrored["app.conf"].interpolation,
    InterpolationMode::Inherit
  );
  assert_eq!(
    mirrored["literal.txt"].interpolation,
    InterpolationMode::Disabled
  );
  for node in mirrored.values() {
    if node.kind == NodeKind::File {
      assert!(node.synced_oid.is_some(), "{}", node.name);
    }
  }
  // Raw contents: templates, interpolated locally.
  let app_local = mirrored["app.conf"].id.clone();
  assert_eq!(
    content(admin_client, &app_local, None).await,
    "db={{DB}} shared={{SHARED}}\n"
  );
  assert_eq!(
    content(admin_client, &app_local, Some(&["crs-local"])).await,
    "db=pw2 shared=from-parent-2\n"
  );
  assert_eq!(
    content(
      admin_client,
      &mirrored["literal.txt"].id,
      Some(&["crs-local"])
    )
    .await,
    "{{NOT_A_SECRET}}\n"
  );

  // An unchanged remote: a refresh writes nothing.
  let before = writes(&mirror.id).await;
  let refreshed = refresh(admin, &mirror.id).await.unwrap();
  assert_eq!(refreshed.synced_commit, mirror.synced_commit);
  assert_eq!(writes(&mirror.id).await, before);

  // A remote edit updates that file only; a remote delete archives.
  edit(admin, &app.id, "db={{DB}}\nextra={{OTHER}}\n").await;
  delete(admin, &obsolete.id).await;
  let refreshed = refresh(admin, &mirror.id).await.unwrap();
  assert_ne!(refreshed.synced_commit, mirror.synced_commit);
  let after = writes(&mirror.id).await;
  assert!(!after.contains_key("obsolete.txt"));
  assert!(
    query::node::get_node(&mirrored["obsolete.txt"].id.0)
      .await
      .unwrap()
      .archived
      .is_some()
  );
  for (path, write) in &after {
    if path == "app.conf" {
      assert_ne!(write, &before[path]);
    } else {
      assert_eq!(write, &before[path], "{path}");
    }
  }
  assert_eq!(
    content(admin_client, &app_local, None).await,
    "db={{DB}}\nextra={{OTHER}}\n"
  );

  // The source owns the tree: node writes are refused, and so are
  // per-node interpolation modes (the remote sets them).
  bad_request(
    CreateNode {
      checkpoint_retention: None,
      filesystem: mirror.id.clone(),
      parent: 1,
      name: String::from("local.txt"),
      perm: None,
      kind: NodeKind::File,
      checkpointing: None,
      interpolation: None,
      data: Some(String::from("local")),
      checkpoint: None,
      checkpoint_name: None,
      checkpoint_description: None,
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(admin)
    .await,
    "sourced from provider",
  );
  bad_request(
    UpdateNodeData {
      id: app_local.clone(),
      data: String::from("local"),
      checkpoint: None,
      checkpoint_name: None,
      checkpoint_description: None,
      interpolated: false,
      environments: Vec::new(),
    }
    .resolve(admin)
    .await,
    "sourced from provider",
  );
  bad_request(
    UpdateNode {
      id: app_local.clone(),
      interpolation: Some(InterpolationMode::Brackets),
      ..Default::default()
    }
    .resolve(admin)
    .await,
    "sourced from another Cicada Core",
  );

  // ==== rendered by the remote ====
  // Rendered against remote environments: the files hold the
  // resolved secrets, and never interpolate again locally
  // (Disabled), an escaped placeholder included.
  let rendered = UpdateFilesystem {
    source_environments: Some(vec![String::from(
      " crs-remote/prod ",
    )]),
    ..update_fs(&mirror.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert!(rendered.last_error.is_none(), "{:?}", rendered.last_error);
  assert_eq!(rendered.source_environments, ["crs-remote/prod"]);
  assert_stamp(&rendered, &remote.id, true);
  assert_eq!(
    rendered.interpolation,
    InterpolationMode::CurlyBrackets
  );
  let mirrored = tree(&mirror.id).await;
  for node in mirrored.values() {
    if node.kind == NodeKind::File {
      assert_eq!(
        node.interpolation,
        InterpolationMode::Disabled,
        "{}",
        node.name
      );
      assert!(
        node
          .synced_oid
          .as_deref()
          .is_some_and(|m| m.starts_with("ci2:")),
        "{:?}",
        node.synced_oid
      );
    }
  }
  assert_eq!(
    content(admin_client, &app_local, None).await,
    "db=pw2\nextra=1\n"
  );
  // The marker's content id is keyed (with the filesystem's key),
  // never the bare sha256 of the rendered bytes, which hold the
  // remote secret.
  let bare = {
    use sha2::Digest as _;
    sha2::Sha256::digest(b"db=pw2\nextra=1\n")
      .iter()
      .map(|b| format!("{b:02x}"))
      .collect::<String>()
  };
  let app_marker = mirrored["app.conf"].synced_oid.clone().unwrap();
  assert!(!app_marker.contains(&bare), "{app_marker}");
  let escaped = mirrored["escaped.conf"].id.clone();
  assert_eq!(
    content(admin_client, &escaped, None).await,
    "lit={{KEEP}}\n"
  );
  // crs-local holds a KEEP: still not interpolated.
  assert_eq!(
    content(admin_client, &escaped, Some(&["crs-local"])).await,
    "lit={{KEEP}}\n"
  );
  assert_eq!(
    content(admin_client, &mirrored["literal.txt"].id, None).await,
    "{{NOT_A_SECRET}}\n"
  );
  bad_request(
    UpdateNode {
      id: app_local.clone(),
      interpolation: Some(InterpolationMode::Brackets),
      ..Default::default()
    }
    .resolve(admin)
    .await,
    "sourced from another Cicada Core",
  );
  // Unchanged: nothing written.
  let before = writes(&mirror.id).await;
  let refreshed = refresh(admin, &mirror.id).await.unwrap();
  assert_eq!(refreshed.synced_commit, rendered.synced_commit);
  assert_eq!(writes(&mirror.id).await, before);
  // A remote secret change rewrites the files it changes, only.
  set_secrets(admin, remote_prod, "DB=pw3\n").await;
  let refreshed = refresh(admin, &mirror.id).await.unwrap();
  assert_ne!(refreshed.synced_commit, rendered.synced_commit);
  assert_stamp(&refreshed, &remote.id, true);
  let after = writes(&mirror.id).await;
  for (path, write) in &after {
    if path == "app.conf" {
      assert_ne!(write, &before[path]);
    } else {
      assert_eq!(write, &before[path], "{path}");
    }
  }
  assert_eq!(
    content(admin_client, &app_local, None).await,
    "db=pw3\nextra=1\n"
  );
  // A change no file uses rewrites nothing.
  set_secrets(admin, remote_prod, "UNUSED=1\n").await;
  let refreshed_again = refresh(admin, &mirror.id).await.unwrap();
  assert_ne!(refreshed_again.synced_commit, refreshed.synced_commit);
  assert_eq!(writes(&mirror.id).await, after);
  // The markers are keyed with the filesystem's key: rotating it
  // refetches every rendered file once and marks it under the new
  // key (the contents unchanged); the refresh after that rewrites
  // nothing.
  let rotated_key =
    seeded_memory_key("crs-marker-rotated", 181).await;
  UpdateFilesystem {
    encryption_key: Some(rotated_key.id.clone()),
    ..update_fs(&mirror.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  let rotated = refresh(admin, &mirror.id).await.unwrap();
  assert_ne!(rotated.synced_commit, refreshed_again.synced_commit);
  let after_rotation = writes(&mirror.id).await;
  for (path, (_, marker)) in &after_rotation {
    if marker.as_deref().is_some_and(|m| m.starts_with("ci2:")) {
      assert_ne!(marker, &after[path].1, "{path}");
    }
  }
  assert_eq!(
    content(admin_client, &app_local, None).await,
    "db=pw3\nextra=1\n"
  );
  refresh(admin, &mirror.id).await.unwrap();
  assert_eq!(writes(&mirror.id).await, after_rotation);
  // A file the remote fails to render (a secret it lacks) keeps
  // its previous content, the others apply, and the error names
  // it; once the remote holds the secret, the file follows.
  let late =
    file(admin, &remote.id, 1, "late.conf", "v={{DB}}\n").await;
  refresh(admin, &mirror.id).await.unwrap();
  let mirrored = tree(&mirror.id).await;
  let late_local = mirrored["late.conf"].id.clone();
  let extra_local = mirrored["conf.d/extra.conf"].id.clone();
  assert_eq!(
    content(admin_client, &late_local, None).await,
    "v=pw3\n"
  );
  edit(admin, &late.id, "v={{CRS_MISSING}}\n").await;
  edit(admin, &extra.id, "extra2\n").await;
  refresh(admin, &mirror.id)
    .await
    .expect_err("late.conf fails to render");
  let last_error =
    query::filesystem::get_filesystem(mirror.id.0.clone())
      .await
      .unwrap()
      .last_error
      .unwrap_or_default();
  assert!(last_error.contains("'late.conf'"), "{last_error}");
  assert!(last_error.contains("CRS_MISSING"), "{last_error}");
  assert!(!last_error.contains("extra.conf"), "{last_error}");
  assert_eq!(
    content(admin_client, &late_local, None).await,
    "v=pw3\n"
  );
  assert_eq!(
    content(admin_client, &extra_local, None).await,
    "extra2\n"
  );
  set_secrets(admin, remote_prod, "CRS_MISSING=m\n").await;
  let fixed = refresh(admin, &mirror.id).await.unwrap();
  assert!(fixed.last_error.is_none(), "{:?}", fixed.last_error);
  assert_eq!(content(admin_client, &late_local, None).await, "v=m\n");
  delete(admin, &late.id).await;
  refresh(admin, &mirror.id).await.unwrap();
  assert!(!tree(&mirror.id).await.contains_key("late.conf"));

  // Back to raw: the templates, and the remote's own modes again
  // (the filesystem's mode is the remote's, so they interpolate
  // locally).
  let raw = UpdateFilesystem {
    source_environments: Some(Vec::new()),
    ..update_fs(&mirror.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert!(raw.source_environments.is_empty());
  assert_stamp(&raw, &remote.id, false);
  let mirrored = tree(&mirror.id).await;
  assert_eq!(
    mirrored["app.conf"].interpolation,
    InterpolationMode::Inherit
  );
  assert_eq!(
    mirrored["literal.txt"].interpolation,
    InterpolationMode::Disabled
  );
  assert_eq!(
    content(admin_client, &app_local, Some(&["crs-local"])).await,
    "db=pw3\nextra=local-other\n"
  );

  // Rendered from the create on: the filesystem's own mode still
  // defaults to the remote's (the files are Disabled).
  let rendered_create = CreateFilesystem::resolve(
    CreateFilesystem {
      source_environments: Some(vec![String::from(
        "crs-remote/prod",
      )]),
      ..sourced("crs-rendered", &api.id, "crs-src", key)
    },
    admin,
  )
  .await
  .unwrap();
  assert!(
    rendered_create.last_error.is_none(),
    "{:?}",
    rendered_create.last_error
  );
  assert_stamp(&rendered_create, &remote.id, true);
  assert_eq!(
    rendered_create.interpolation,
    InterpolationMode::CurlyBrackets
  );
  let rendered_tree = tree(&rendered_create.id).await;
  assert_eq!(
    rendered_tree["app.conf"].interpolation,
    InterpolationMode::Disabled
  );
  assert_eq!(
    content(admin_client, &rendered_tree["app.conf"].id, None).await,
    "db=pw3\nextra=1\n"
  );
  // The remote user must be granted each environment: one it is
  // not (a local one here), or a missing one, is refused at the
  // create (verified against the remote, nothing created).
  let filesystems =
    query::filesystem::count_filesystems(None).await.unwrap();
  for environment in ["crs-local", "crs-missing"] {
    bad_request(
      CreateFilesystem::resolve(
        CreateFilesystem {
          source_environments: Some(vec![String::from(environment)]),
          ..sourced("crs-ungranted", &api.id, "crs-src", key)
        },
        admin,
      )
      .await,
      "not readable by the remote user",
    );
  }
  // And the fields of the other kind, before the remote is asked.
  bad_request(
    CreateFilesystem::resolve(
      CreateFilesystem {
        git_ref: Some(String::from("main")),
        ..sourced("crs-git-ref", &api.id, "crs-src", key)
      },
      admin,
    )
    .await,
    "'git_ref' only applies to filesystems sourced from a Git provider",
  );
  let git = fp::create_provider(fp::CreateProviderQuery {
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
    name: String::from("crs-fp-git"),
    kind: ProviderKind::Git,
    endpoint: String::from("https://git.crs.invalid"),
    poll_interval_secs: 0,
    token_path: None,
    encryption_key: None,
    credential: None,
    jwt_path: None,
  })
  .await
  .unwrap();
  bad_request(
    CreateFilesystem::resolve(
      CreateFilesystem {
        source_environments: Some(vec![String::from(
          "crs-remote/prod",
        )]),
        ..sourced("crs-git-envs", &git.id, "org/configs", key)
      },
      admin,
    )
    .await,
    "'source_environments' only applies to Cicada",
  );
  assert_eq!(
    query::filesystem::count_filesystems(None).await.unwrap(),
    filesystems
  );
  // A git source's ref stays with git: moved onto a Cicada provider
  // without one (sent, it is refused above), it is dropped.
  let from_git = keyed_filesystem("crs-from-git", key).await;
  query::filesystem::update_filesystem(
    &update_fs(&from_git.id),
    SourceChange::Set(fs_source::Source {
      filesystem: from_git.id.clone(),
      provider: git.id.clone(),
      repo: String::from("org/configs"),
      git_ref: Some(String::from("main")),
      subpath: String::new(),
      environments: Vec::new(),
      synced_commit: None,
    }),
  )
  .await
  .unwrap();
  let moved = UpdateFilesystem {
    provider: Some(api.id.clone()),
    repo: Some(String::from("crs-src")),
    subpath: Some(String::from("conf.d")),
    ..update_fs(&from_git.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert!(moved.git_ref.is_none());
  assert!(moved.last_error.is_none(), "{:?}", moved.last_error);
  assert_stamp(&moved, &remote.id, false);
  assert_eq!(paths(&tree(&from_git.id).await), ["extra.conf"]);

  // ==== a folder, a single file ====
  // Signing key mode, the remote filesystem by id: a single file
  // lands at the root.
  let single = CreateFilesystem::resolve(
    CreateFilesystem {
      subpath: Some(String::from("bin/run.sh")),
      ..sourced("crs-single", &signed.id, &remote.id.0, key)
    },
    admin,
  )
  .await
  .unwrap();
  assert!(single.last_error.is_none(), "{:?}", single.last_error);
  let single_tree = tree(&single.id).await;
  assert_eq!(paths(&single_tree), ["run.sh"]);
  assert_eq!(single_tree["run.sh"].perm, Some(0o755));
  assert_eq!(
    content(admin_client, &single_tree["run.sh"].id, None).await,
    "#!/bin/sh\necho run\n"
  );
  // A folder that disappears from the remote: an error, and the
  // local tree kept.
  let folder = CreateFilesystem::resolve(
    CreateFilesystem {
      subpath: Some(String::from("sub")),
      ..sourced("crs-sub", &api.id, "crs-src", key)
    },
    admin,
  )
  .await
  .unwrap();
  assert_eq!(paths(&tree(&folder.id).await), ["one.txt"]);
  delete(admin, &sub.id).await;
  refresh(admin, &folder.id)
    .await
    .expect_err("the subpath is gone");
  let failed = query::filesystem::get_filesystem(folder.id.0.clone())
    .await
    .unwrap();
  let last_error = failed.last_error.unwrap_or_default();
  assert!(last_error.contains("has no 'sub'"), "{last_error}");
  assert_eq!(paths(&tree(&folder.id).await), ["one.txt"]);

  // ==== mutual sourcing settles ====
  // X hand-made, Y mirroring X; then X sources Y: markers pass
  // through, so after the flip neither side writes again.
  let x = keyed_filesystem("crs-mutual-x", key).await;
  file(admin, &x.id, 1, "x1.txt", "x1\n").await;
  grants.filesystem(&x.id).await;
  let y = CreateFilesystem::resolve(
    sourced("crs-mutual-y", &api.id, "crs-mutual-x", key),
    admin,
  )
  .await
  .unwrap();
  grants.filesystem(&y.id).await;
  assert_eq!(paths(&tree(&y.id).await), ["x1.txt"]);
  let flipped = UpdateFilesystem {
    provider: Some(api.id.clone()),
    repo: Some(String::from("crs-mutual-y")),
    ..update_fs(&x.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert!(flipped.last_error.is_none(), "{:?}", flipped.last_error);
  let settled = (writes(&x.id).await, writes(&y.id).await);
  for _ in 0..2 {
    refresh(admin, &y.id).await.unwrap();
    refresh(admin, &x.id).await.unwrap();
  }
  assert_eq!((writes(&x.id).await, writes(&y.id).await), settled);
  assert_eq!(
    content(admin_client, &tree(&x.id).await["x1.txt"].id, None)
      .await,
    "x1\n"
  );

  // ==== a name that resolves to another filesystem ====
  let named = keyed_filesystem("crs-rename-src", key).await;
  file(admin, &named.id, 1, "r.txt", "r\n").await;
  grants.filesystem(&named.id).await;
  let by_name = CreateFilesystem::resolve(
    sourced("crs-by-name", &api.id, "crs-rename-src", key),
    admin,
  )
  .await
  .unwrap();
  assert_stamp(&by_name, &named.id, false);
  UpdateFilesystem {
    name: Some(String::from("crs-rename-old")),
    ..update_fs(&named.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  let reused = keyed_filesystem("crs-rename-src", key).await;
  file(admin, &reused.id, 1, "other.txt", "other\n").await;
  grants.filesystem(&reused.id).await;
  refresh(admin, &by_name.id)
    .await
    .expect_err("the name now resolves to another filesystem");
  let failed =
    query::filesystem::get_filesystem(by_name.id.0.clone())
      .await
      .unwrap();
  let last_error = failed.last_error.unwrap_or_default();
  assert!(
    last_error.contains("now resolves to another filesystem"),
    "{last_error}"
  );
  assert!(last_error.contains(&reused.id.0), "{last_error}");
  assert_eq!(paths(&tree(&by_name.id).await), ["r.txt"]);
  // Pointing the source at that id confirms it.
  let confirmed = UpdateFilesystem {
    repo: Some(reused.id.0.clone()),
    ..update_fs(&by_name.id)
  }
  .resolve(admin)
  .await
  .unwrap();
  assert!(
    confirmed.last_error.is_none(),
    "{:?}",
    confirmed.last_error
  );
  assert_eq!(paths(&tree(&by_name.id).await), ["other.txt"]);

  // ==== onto a git provider ====
  // The Cicada source set the synced files' modes, git leaves them
  // to the user: the move resets them to Inherit. (The handler
  // picks this change after verifying the git source, which needs
  // a reachable repository; here the change itself.)
  query::filesystem::update_filesystem(
    &update_fs(&rendered_create.id),
    SourceChange::SetResetModes(fs_source::Source {
      filesystem: rendered_create.id.clone(),
      provider: git.id.clone(),
      repo: String::from("org/configs"),
      git_ref: None,
      subpath: String::new(),
      environments: Vec::new(),
      synced_commit: None,
    }),
  )
  .await
  .unwrap();
  let reset = tree(&rendered_create.id).await;
  assert!(!reset.is_empty());
  for node in reset.values() {
    assert_eq!(
      node.interpolation,
      InterpolationMode::Inherit,
      "{}",
      node.name
    );
  }
}
