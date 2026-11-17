use std::collections::HashMap;
use std::time::Duration;

use cicada_client::entities::provider::ProviderRecord;
use mogh_encryption::Zeroizing;
use mogh_error::anyhow::{Context as _, anyhow};
use secrecy::{ExposeSecret as _, SecretString};
use serde::Deserialize;
use serde_json::json;

use futures_util::{StreamExt as _, TryStreamExt as _, stream};

use crate::clients::{
  CachedToken, FAN_OUT, MAX_WALK_DEPTH, MAX_WALK_NODES,
  MAX_WALK_PATH_BYTES, PAYLOAD_CAP, ProviderCredential,
  SMALL_ANSWER_CAP, TokenCache, cicada, ensure_success, found_json,
  http_client, send_json, send_request, url_with_segments,
};

/// The bounds of a Path mode state's folder walk, see
/// [Vault::path_states].
#[derive(Clone, Copy)]
struct WalkBounds {
  /// Entries listed (names and folders), all folders together.
  entries: usize,
  /// Folders nested below the location.
  depth: usize,
  /// The names' path bytes, added up.
  path_bytes: usize,
}

/// The KV field holding a Vault encryption key's base64url master key.
const KEY_FIELD: &str = "key";

/// What a Vault encryption key's location holds, see
/// [Vault::fetch_key_location].
pub enum KeyLocation {
  /// No readable secret: none was ever written, or its current
  /// version is deleted or destroyed.
  Empty,
  /// A secret without a `key` field: not a Cicada key.
  Foreign,
  /// The base64url encoded master key in the secret's `key` field.
  Key(Zeroizing<String>),
}

/// The default `field` read from each KV secret in Path mode.
pub const DEFAULT_FIELD: &str = "value";

const TOKEN_HEADER: &str = "X-Vault-Token";

/// The header naming the namespace a request works in (Vault
/// Enterprise, HCP Vault), see [VaultSettings::namespace].
const NAMESPACE_HEADER: &str = "X-Vault-Namespace";

/// The AppRole auth mount without one configured.
pub const DEFAULT_APPROLE_MOUNT: &str = "auth/approle";

/// The JWT login's auth mount without one configured: the
/// Kubernetes auth method's, which takes a projected service
/// account token (`auth/jwt` takes the same login).
pub const DEFAULT_JWT_MOUNT: &str = "auth/kubernetes";

/// A Vault provider's settings (decision D18), each optional: the
/// namespace a provider works in, the path its KV v2 secrets
/// engine is mounted at, and the path of its AppRole auth method.
/// Validated by the write api (written without surrounding slashes,
/// plain segments, see `provider_rules::validate_vault_setting`).
#[derive(Clone, Copy, Default)]
pub struct VaultSettings<'a> {
  /// Sent as `X-Vault-Namespace` with every request, the AppRole
  /// login included (eg. `admin` on HCP Vault Dedicated). None: the
  /// root namespace.
  pub namespace: Option<&'a str>,
  /// The KV v2 mount a location is read under (eg. `teams/a`, a
  /// nested one). None: the first segment of a location names its
  /// mount (`secret/app`).
  pub kv_mount: Option<&'a str>,
  /// The auth method's mount, `auth/` included, of the AppRole or
  /// JWT login: the login is `{auth_mount}/login`. None:
  /// [DEFAULT_APPROLE_MOUNT] / [DEFAULT_JWT_MOUNT].
  pub auth_mount: Option<&'a str>,
  /// The JWT login's role (with a workload identity token as the
  /// credential).
  pub role: Option<&'a str>,
}

impl<'a> VaultSettings<'a> {
  pub fn of_provider(
    record: &'a ProviderRecord,
  ) -> VaultSettings<'a> {
    VaultSettings {
      namespace: record.namespace.as_deref(),
      kv_mount: record.kv_mount.as_deref(),
      auth_mount: record.auth_mount.as_deref(),
      role: record.role.as_deref(),
    }
  }
}

/// The remote named in transport errors (see [send_request]).
const VAULT: &str = "Vault endpoint";

/// Where a cached login token was minted: the provider id,
/// the (normalized) endpoint it logged in at, the namespace and
/// auth mount of the login, and the login (the AppRole role id, or
/// `jwt:` and the JWT login's role). A token is only ever reused by
/// a client of the same provider pointing at the same Vault,
/// namespace and mount with the same login: after an
/// endpoint move, a client built from the old record (an
/// interpolation in flight across the update) can still log in at
/// the old endpoint and cache that token after [forget_token] ran,
/// and keyed by the provider id alone the next client of the moved
/// provider would send the old Vault's token to the new endpoint
/// (or a token of another namespace, which Vault refuses there).
#[derive(Clone, PartialEq, Eq, Hash)]
struct TokenKey {
  provider: String,
  endpoint: String,
  namespace: Option<String>,
  auth_mount: String,
  login: String,
}

/// Login tokens (AppRole, JWT), reused across clients of the same
/// provider, endpoint and login ([TokenKey]) until 90% of
/// their lease (see [Vault::token]); one without a lease until
/// Vault rejects it, or [forget_token].
static LOGIN_TOKENS: TokenCache<TokenKey> = TokenCache::new();

/// How soon after its login a refused (403) token is taken to be
/// refused by policy, not revoked: kept, and no new login made (see
/// [Vault::send]). A minute: a policy denial costs at most one
/// login per minute and slot however often it is hit (a device
/// fingerprint of a Path mode mapping whose token lacks the metadata
/// read made one per call), and a policy fixed on the Vault side
/// reaches the next login within about as long. A token revoked in
/// its first minute stays refused for what is left of it. A token
/// whose login answered a use limit (`auth.num_uses`, a role's
/// `token_num_uses`) is never taken for fresh: the calls of the
/// provider share it and can spend its uses in seconds, after which
/// Vault answers 403 for it, so its refusal logs in again.
const FRESH_LOGIN: Duration = Duration::from_secs(60);

/// Drop every cached login token of the provider (any
/// endpoint / login), so the next call logs in afresh. Call on
/// provider-level writes (the endpoint / credential may have
/// changed) and delete.
pub fn forget_token(provider_id: &str) {
  LOGIN_TOKENS.retain(|key| key.provider != provider_id);
}

/// Client for the HashiCorp Vault / OpenBao KV version 2 REST
/// API, used to resolve secret mapping values during
/// interpolation and to store / fetch the master key of Vault
/// kind encryption keys. Authenticates with a token (from a file
/// on the Core host, or a stored inline credential), via AppRole
/// when a role id is configured (the credential then holds the
/// secret id), or with a workload identity token (the credential
/// is the token file, logged in with as the configured role at
/// the Kubernetes / JWT auth mount).
pub struct Vault {
  /// Server address, eg. `https://vault.example.com:8200`
  endpoint: String,
  /// The namespace sent with every request (see [VaultSettings]).
  namespace: Option<String>,
  /// The KV v2 secrets engine mount, eg. `secret`, or a nested one
  /// configured as the provider's `kv_mount` (`teams/a`).
  mount: String,
  /// Whether `mount` is the provider's `kv_mount` (else the first
  /// segment of `path`), for the errors' advice.
  kv_mount: bool,
  /// The location under the mount: the map secret (Map mode) or
  /// the folder names are read under (Path mode, may be empty).
  location: String,
  /// The configured path (slashes trimmed): the location, with the
  /// mount as its first segment unless `kv_mount` is set. What a
  /// Vault key stores as its location ([Vault::kv_location]).
  path: String,
  /// The auth method's mount of the login, `auth/` included.
  auth_mount: String,
  /// The Vault token (token auth), the AppRole secret id (when
  /// `role_id` is set), or the workload identity token file
  /// ([ProviderCredential::Jwt]).
  credential: ProviderCredential,
  /// AppRole role id. When set, the client logs in through
  /// `{auth_mount}/login` instead of using a static token.
  role_id: Option<String>,
  /// The JWT login's role, with a workload identity token.
  role: Option<String>,
  /// The token used for calls when AppRole tokens are not shared
  /// (static token clients, and AppRole clients without a
  /// [Vault::token_cache_key]): acquired once per client.
  token: tokio::sync::OnceCell<SecretString>,
  /// The [LOGIN_TOKENS] slot this client's logins are
  /// shared through (the provider id). None for clients
  /// whose credential may not be the provider's stored one.
  token_cache_key: Option<String>,
}

impl Vault {
  /// `path` is the mapping's KV v2 location (empty for pure
  /// auth probes, which read no secret).
  ///
  /// AppRole logins are shared across clients of the provider (see
  /// [Vault::token]); `credential` must be the provider's stored
  /// credential, or the client must be made
  /// [Vault::without_token_reuse].
  pub fn from_provider(
    record: &ProviderRecord,
    path: &str,
    credential: ProviderCredential,
  ) -> mogh_error::anyhow::Result<Vault> {
    let mut vault = Vault::with_settings(
      &record.endpoint,
      path,
      credential,
      record.credential_id.clone(),
      VaultSettings::of_provider(record),
    )?;
    vault.token_cache_key = Some(record.id.0.clone());
    Ok(vault)
  }

  /// Acquire the call token for this client alone, never through
  /// the provider's shared AppRole token: for probing a candidate
  /// credential that is not the provider's stored one.
  pub fn without_token_reuse(mut self) -> Vault {
    self.token_cache_key = None;
    self
  }

  /// A client with the default [VaultSettings] (the tests'; the
  /// providers' clients take their record's, see
  /// [Vault::from_provider]).
  #[cfg(test)]
  pub fn new(
    endpoint: &str,
    kv_path: &str,
    credential: ProviderCredential,
    role_id: Option<String>,
  ) -> mogh_error::anyhow::Result<Vault> {
    Vault::with_settings(
      endpoint,
      kv_path,
      credential,
      role_id,
      VaultSettings::default(),
    )
  }

  /// `kv_path` is the location under the configured `kv_mount`, or
  /// with none the mount and the location (`mount/sub/path`).
  pub fn with_settings(
    endpoint: &str,
    kv_path: &str,
    credential: ProviderCredential,
    role_id: Option<String>,
    settings: VaultSettings<'_>,
  ) -> mogh_error::anyhow::Result<Vault> {
    // An empty path is allowed for auth-only probes, which read
    // no secret (mapping validation keeps KV accesses off such
    // clients).
    let path = kv_path.trim_matches('/');
    let (mount, location) = match settings.kv_mount {
      Some(mount) => (mount.trim_matches('/'), path),
      None => match path.split_once('/') {
        Some((mount, location)) => (mount, location),
        None => (path, ""),
      },
    };
    let default_mount = if credential.is_jwt() {
      DEFAULT_JWT_MOUNT
    } else {
      DEFAULT_APPROLE_MOUNT
    };
    Ok(Vault {
      endpoint: endpoint.trim_end_matches('/').to_string(),
      namespace: settings.namespace.map(str::to_string),
      mount: mount.to_string(),
      kv_mount: settings.kv_mount.is_some(),
      location: location.to_string(),
      path: path.to_string(),
      auth_mount: settings
        .auth_mount
        .unwrap_or(default_mount)
        .trim_matches('/')
        .to_string(),
      credential,
      role_id: role_id.filter(|role_id| !role_id.trim().is_empty()),
      role: settings
        .role
        .map(str::trim)
        .filter(|role| !role.is_empty())
        .map(str::to_string),
      token: tokio::sync::OnceCell::new(),
      token_cache_key: None,
    })
  }

  /// The KV location the client points at, as stored on Vault
  /// kind encryption key records: the configured path (under the
  /// provider's `kv_mount` when it has one).
  pub fn kv_location(&self) -> String {
    self.path.clone()
  }

  /// How a location is written, for the errors' advice.
  fn location_form(&self) -> String {
    if self.kv_mount {
      format!(
        "`sub/path` under the provider's `kv_mount` '{}'",
        self.mount
      )
    } else {
      String::from("`mount/sub/path`")
    }
  }

  /// The KV secret at the configured location, as the Map mode
  /// name -> value map. Non-string values are kept as compact JSON.
  pub async fn fetch_map(
    &self,
  ) -> mogh_error::anyhow::Result<HashMap<String, Zeroizing<String>>>
  {
    if self.location.is_empty() {
      return Err(anyhow!(
        "Vault Map mode 'path' needs the full location of the map secret ({})",
        self.location_form()
      ));
    }
    self
      .read_kv(None)
      .await?
      .with_context(|| {
        format!(
          "Vault holds no KV secret at '{}/{}'",
          self.mount, self.location
        )
      })
      .map(|data| {
        data.into_iter().map(|(k, v)| (k, json_value(v))).collect()
      })
  }

  /// The KV v2 url (`section`: `data` / `metadata`) of a Path mode
  /// name's secret under the location, or of the configured
  /// location itself with None (Map mode / key storage). The mount
  /// and location are the provider's / mapping's config, as
  /// configured. A name comes from a template (or a listing), so it
  /// must stay under the location: [valid_path_mode_name] refuses
  /// one that would not, and each of its components is appended as
  /// one percent-encoded path segment ([url_with_segments]), so the
  /// url parser cannot re-interpret any of it either. Callers filter
  /// invalid names out ahead of the batch (they resolve as missing
  /// secrets); this is the last line of defense, so no name can
  /// reach the KV url unchecked.
  fn kv_url(
    &self,
    section: &str,
    name: Option<&str>,
  ) -> mogh_error::anyhow::Result<reqwest::Url> {
    if self.mount.is_empty() {
      return Err(anyhow!(
        "Vault KV access needs a mount: set the provider's \
        'kv_mount', or name the mount as the path's first segment"
      ));
    }
    let location = format!(
      "{}/v1/{}/{section}/{}",
      self.endpoint, self.mount, self.location
    );
    let Some(name) = name else {
      return reqwest::Url::parse(&location)
        .context("Invalid Vault endpoint url");
    };
    if !valid_path_mode_name(name) {
      return Err(anyhow!(
        "Invalid Vault secret name {name:?}: names must not \
        contain {PATH_RULE}"
      ));
    }
    url_with_segments(&location, name.split('/'))
  }

  /// The Path mode value for a name: the KV secret at
  /// `location/{name}`, reading `field`. None when the secret (or
  /// the field on it) does not exist.
  pub async fn fetch_value(
    &self,
    name: &str,
    field: &str,
  ) -> mogh_error::anyhow::Result<Option<Zeroizing<String>>> {
    Ok(
      self
        .read_kv(Some(name))
        .await?
        .and_then(|mut data| data.remove(field))
        .map(json_value),
    )
  }

  /// The Path mode name enumeration: the names listed under the
  /// configured location, filtered like a request batch — a listed
  /// name Cicada would refuse to request must not be exported
  /// either.
  pub async fn path_mode_names(
    &self,
    mapping_name: &str,
  ) -> mogh_error::anyhow::Result<Vec<String>> {
    let listed = self.list_names().await?;
    Ok(split_path_names(&listed, mapping_name).0)
  }

  /// The Path mode remote state: the KV metadata (see
  /// [Vault::read_kv_metadata]) of every secret under the
  /// configured location, nested ones included, at most [FAN_OUT]
  /// reads in flight. Names whose secret disappeared between the
  /// listing and the read are left out.
  ///
  /// A placeholder may name a nested secret (`[[db/password]]`,
  /// see [valid_path_mode_name]), and the state must change
  /// whenever a value the mapping can serve does: a rotated nested
  /// secret has to move the environments' fingerprint, which a
  /// device compares before it refetches (C5-13, decision D19). So
  /// the location's folders are walked ([Vault::path_state_names]),
  /// bounded like the synced tree walks: [MAX_WALK_NODES] entries
  /// listed, [MAX_WALK_DEPTH] folders deep, [MAX_WALK_PATH_BYTES]
  /// of names. A location past a bound fails the state, and with it
  /// makes the fingerprint volatile (the devices read in full)
  /// rather than vouch for names it did not cover. The enumeration
  /// ([Vault::path_mode_names]) stays the location's own names.
  pub async fn path_states(
    &self,
    mapping_name: &str,
  ) -> mogh_error::anyhow::Result<Vec<(String, String)>> {
    let names = self
      .path_state_names(
        mapping_name,
        WalkBounds {
          entries: MAX_WALK_NODES,
          depth: MAX_WALK_DEPTH,
          path_bytes: MAX_WALK_PATH_BYTES,
        },
      )
      .await?;
    // Collected before streaming: a lazily mapped iterator leaves
    // the future type higher-ranked over the name borrow, which
    // the spawned callers cannot prove Send.
    let reads = names
      .iter()
      .map(|name| {
        let vault = &self;
        async move {
          let state = vault.read_kv_metadata(Some(name)).await?;
          Ok::<_, mogh_error::anyhow::Error>(
            state.map(|state| (name.clone(), state)),
          )
        }
      })
      .collect::<Vec<_>>();
    Ok(
      stream::iter(reads)
        .buffer_unordered(FAN_OUT)
        .try_collect::<Vec<_>>()
        .await?
        .into_iter()
        .flatten()
        .collect(),
    )
  }

  /// The Path mode values for a batch of names, reading `field`
  /// (default [DEFAULT_FIELD]) from each, at most [FAN_OUT] calls
  /// in flight. A name that cannot be a KV path is never sent, and
  /// comes back missing (None) like any name the store does not
  /// hold.
  pub async fn path_values(
    &self,
    names: &[String],
    field: Option<&str>,
    mapping_name: &str,
  ) -> mogh_error::anyhow::Result<
    Vec<(String, Option<Zeroizing<String>>)>,
  > {
    let field = field.unwrap_or(DEFAULT_FIELD);
    let (names, invalid) = split_path_names(names, mapping_name);
    // Collected before streaming, see [Vault::path_states].
    let reads = names
      .iter()
      .map(|name| {
        let vault = &self;
        async move {
          let value = vault.fetch_value(name, field).await?;
          Ok::<_, mogh_error::anyhow::Error>((name.clone(), value))
        }
      })
      .collect::<Vec<_>>();
    let mut values: Vec<(String, Option<Zeroizing<String>>)> =
      stream::iter(reads)
        .buffer_unordered(FAN_OUT)
        .try_collect()
        .await?;
    values.extend(invalid.into_iter().map(|name| (name, None)));
    Ok(values)
  }

  /// Store a base64url encoded master key as the KV secret at the
  /// configured location, under the `key` field, only if no secret
  /// exists there (KV v2 check-and-set `cas: 0`). False when Vault
  /// refuses the write (400): the location is taken, by a create
  /// that won a race or a secret whose current version is deleted
  /// or destroyed. Nothing is ever written over.
  pub async fn store_key(
    &self,
    encoded_key: &str,
  ) -> mogh_error::anyhow::Result<bool> {
    if self.location.is_empty() {
      return Err(anyhow!(
        "Vault encryption key 'path' needs the full location of the key secret ({})",
        self.location_form()
      ));
    }
    let response = self
      .send(
        reqwest::Method::POST,
        self.kv_url("data", None)?,
        Some(&json!({
          "options": { "cas": 0 },
          "data": { KEY_FIELD: encoded_key },
        })),
      )
      .await?;
    if response.status() == reqwest::StatusCode::BAD_REQUEST {
      return Ok(false);
    }
    ensure_success(response, "Vault store key failed").await?;
    Ok(true)
  }

  /// The base64url encoded master key stored at the configured
  /// location by [Vault::store_key]. None when no secret (or no
  /// `key` field on it) exists there.
  pub async fn fetch_key(
    &self,
  ) -> mogh_error::anyhow::Result<Option<Zeroizing<String>>> {
    Ok(match self.fetch_key_location().await? {
      KeyLocation::Key(key) => Some(key),
      KeyLocation::Empty | KeyLocation::Foreign => None,
    })
  }

  /// What the configured location holds: [Vault::fetch_key],
  /// telling a secret without a `key` field (never a Cicada key)
  /// from no secret at all.
  pub async fn fetch_key_location(
    &self,
  ) -> mogh_error::anyhow::Result<KeyLocation> {
    Ok(match self.read_kv(None).await? {
      None => KeyLocation::Empty,
      Some(mut data) => match data.remove(KEY_FIELD) {
        Some(key) => KeyLocation::Key(json_value(key)),
        None => KeyLocation::Foreign,
      },
    })
  }

  /// The names directly under the configured location, from a KV
  /// v2 metadata LIST (no secret data is read). Folder entries
  /// (trailing `/`) are skipped: the enumeration (the env file
  /// export) serves the location's own names. Empty when the
  /// location does not exist. The token needs the `list`
  /// capability on `{mount}/metadata/...`.
  pub async fn list_names(
    &self,
  ) -> mogh_error::anyhow::Result<Vec<String>> {
    Ok(
      self
        .list_keys(None)
        .await?
        .into_iter()
        .filter(|key| !key.ends_with('/'))
        .collect(),
    )
  }

  /// The keys a KV v2 metadata LIST answers for the configured
  /// location, or a `folder` under it (a valid Path mode name):
  /// names, and folders with their trailing `/`. Empty when there
  /// is nothing there.
  async fn list_keys(
    &self,
    folder: Option<&str>,
  ) -> mogh_error::anyhow::Result<Vec<String>> {
    let mut url = self.kv_url("metadata", folder)?;
    url.set_query(Some("list=true"));
    let response = self.send(reqwest::Method::GET, url, None).await?;
    Ok(
      found_json::<ListKvResponse>(
        response,
        "Vault list KV names failed",
        "Failed to parse Vault KV list response",
        PAYLOAD_CAP,
      )
      .await?
      .map(|res| res.data.keys)
      .unwrap_or_default(),
    )
  }

  /// Every name a placeholder can read under the configured
  /// location, a nested one by its path under it (`db/password`),
  /// for [Vault::path_states]: the location listed, then each
  /// folder it holds, breadth first, within `bounds` (past one, an
  /// error saying which). A folder whose path no placeholder could
  /// name ([valid_path_mode_name]) is not walked, and the names are
  /// filtered like a request batch ([split_path_names]): what
  /// cannot be read needs no state.
  async fn path_state_names(
    &self,
    mapping_name: &str,
    bounds: WalkBounds,
  ) -> mogh_error::anyhow::Result<Vec<String>> {
    let mut names = Vec::new();
    // A folder's path under the location ("" for the location)
    // and its depth.
    let mut folders =
      std::collections::VecDeque::from([(String::new(), 0usize)]);
    let (mut listed, mut path_bytes) = (0usize, 0usize);
    while let Some((folder, depth)) = folders.pop_front() {
      let keys = self
        .list_keys((!folder.is_empty()).then_some(folder.as_str()))
        .await?;
      listed += keys.len();
      if listed > bounds.entries {
        return Err(anyhow!(
          "Vault location holds more than {} entries: its nested \
          secrets are not tracked",
          bounds.entries
        ));
      }
      for key in keys {
        let path = if folder.is_empty() {
          key
        } else {
          format!("{folder}/{key}")
        };
        path_bytes += path.len();
        if path_bytes > bounds.path_bytes {
          return Err(anyhow!(
            "Vault location's names add up to more than {} bytes: \
            its nested secrets are not tracked",
            bounds.path_bytes
          ));
        }
        match path.strip_suffix('/') {
          Some(nested) if valid_path_mode_name(nested) => {
            if depth + 1 > bounds.depth {
              return Err(anyhow!(
                "Vault location is deeper than {} folders: its \
                nested secrets are not tracked",
                bounds.depth
              ));
            }
            folders.push_back((nested.to_string(), depth + 1));
          }
          Some(_) => {}
          None => names.push(path),
        }
      }
    }
    Ok(split_path_names(&names, mapping_name).0)
  }

  /// The KV v2 metadata of a Path mode name's secret (or, with
  /// None, the secret at the configured location), as an opaque
  /// state string over the updated time, the current version and
  /// that version's soft-deletion / destruction state — deleting
  /// or destroying the served version changes what a data read
  /// returns without moving `updated_time`, so the state must
  /// cover it. No secret data is read. None when no secret
  /// exists there.
  pub async fn read_kv_metadata(
    &self,
    name: Option<&str>,
  ) -> mogh_error::anyhow::Result<Option<String>> {
    let response = self
      .send(
        reqwest::Method::GET,
        self.kv_url("metadata", name)?,
        None,
      )
      .await?;
    let Some(res) = found_json::<ReadKvMetadataResponse>(
      response,
      "Vault read KV metadata failed",
      "Failed to parse Vault KV metadata response",
      PAYLOAD_CAP,
    )
    .await?
    else {
      return Ok(None);
    };
    let meta = res.data;
    let version = meta
      .versions
      .get(&meta.current_version.to_string())
      .cloned()
      .unwrap_or_default();
    Ok(Some(format!(
      "{}@{}@{}@{}",
      meta.updated_time,
      meta.current_version,
      version.deletion_time,
      version.destroyed
    )))
  }

  /// Verify the endpoint / token without reading any secret.
  pub async fn probe(&self) -> mogh_error::anyhow::Result<()> {
    let url = reqwest::Url::parse(&format!(
      "{}/v1/auth/token/lookup-self",
      self.endpoint
    ))
    .context("Invalid Vault endpoint url")?;
    let response = self.send(reqwest::Method::GET, url, None).await?;
    match ensure_success(response, "Vault probe failed").await {
      // A 508 is a Cicada Core's loop guard answering: the
      // endpoint is reachable and speaks the dialect. The loop
      // itself is a runtime property, guarded on every read — two
      // Cores can close one no create could see, so the probe does
      // not refuse the one case (an endpoint looping straight back
      // here) it could. The Cicada kind refuses this Core as an
      // endpoint outright; the Vault kind serves the e2e-pinned
      // self-mapping setup, whose reads answer the 508.
      Err(e) if cicada::is_hop_limit(&e) => Ok(()),
      result => result.map(drop),
    }
  }

  /// Read the data of a Path mode name's KV v2 secret, or of the
  /// one at the configured location with None (see
  /// [Vault::kv_url]). None on 404 (no secret there, or deleted
  /// current version).
  async fn read_kv(
    &self,
    name: Option<&str>,
  ) -> mogh_error::anyhow::Result<
    Option<HashMap<String, serde_json::Value>>,
  > {
    let response = self
      .send(reqwest::Method::GET, self.kv_url("data", name)?, None)
      .await?;
    Ok(
      found_json::<ReadKvResponse>(
        response,
        "Vault read KV secret failed",
        "Failed to parse Vault KV response",
        PAYLOAD_CAP,
      )
      .await?
      .map(|res| res.data.data),
    )
  }

  /// Send an authenticated request. A 403 on a reused login token
  /// (revoked, its uses spent, or expired ahead of its lease) drops
  /// it from the shared cache and retries once with a fresh login,
  /// unless the token was minted within [FRESH_LOGIN] and has no use
  /// limit: Vault answers a policy denial with 403 too, and a token
  /// refused that soon after its login is refused by policy (the 403
  /// is the answer, no second login is made). A denial lasting past
  /// the window logs in again once per window at most, which also
  /// picks up a policy fixed meanwhile.
  ///
  /// The endpoint may be another Cicada Core's Vault compatible
  /// API, which resolves the environment's mappings like its
  /// native reads: the request carries the Cicada provider hop
  /// count ([cicada::current_hops] + 1), so mappings between Cores
  /// forming a loop through it fail fast too. Past the limit the
  /// Core at the other end refuses the request (508, typed by
  /// [ensure_success]); nothing is refused here, since the endpoint
  /// may as well be a Vault or OpenBao, which ignores the header.
  async fn send(
    &self,
    method: reqwest::Method,
    url: reqwest::Url,
    body: Option<&serde_json::Value>,
  ) -> mogh_error::anyhow::Result<reqwest::Response> {
    let hops = cicada::current_hops().saturating_add(1);
    let client = http_client("Vault")?;
    let token = self.token().await?;
    let namespace = self.namespace.as_deref();
    let response = dispatch(
      &client,
      method.clone(),
      &url,
      body,
      token.expose_secret(),
      namespace,
      hops,
    )
    .await?;
    if response.status() == reqwest::StatusCode::FORBIDDEN
      && self.forget_reused_token(token.expose_secret()).await
    {
      debug!("Vault rejected a reused login token, logging in again");
      let token = self.token().await?;
      return dispatch(
        &client,
        method,
        &url,
        body,
        token.expose_secret(),
        namespace,
        hops,
      )
      .await;
    }
    Ok(response)
  }

  /// The shared AppRole token slot of this client's provider,
  /// endpoint and role (see [TokenKey]), when its logins are
  /// shared.
  fn token_key(&self) -> Option<TokenKey> {
    Some(TokenKey {
      provider: self.token_cache_key.clone()?,
      endpoint: self.endpoint.clone(),
      namespace: self.namespace.clone(),
      auth_mount: self.auth_mount.clone(),
      login: self.login_name()?,
    })
  }

  /// The login this client makes, when it logs in rather than uses
  /// a static token: the AppRole role id, or `jwt:` and the JWT
  /// login's role (a workload identity token as the credential).
  fn login_name(&self) -> Option<String> {
    if self.credential.is_jwt() {
      return Some(format!(
        "jwt:{}",
        self.role.as_deref().unwrap_or_default()
      ));
    }
    self.role_id.clone()
  }

  /// The call token. AppRole clients of a provider share
  /// one login (cached under the provider id, endpoint and role id
  /// until 90% of its lease has passed); other clients acquire
  /// theirs once.
  ///
  /// A client built from a provider record read just before a
  /// credential update can log in with the previous secret id
  /// after [forget_token] ran, and cache that token. It is not
  /// guarded against: the token is as valid as one minted a
  /// moment earlier (Vault does not revoke issued tokens when a
  /// secret id is rotated), and a destroyed secret id fails the
  /// login instead. Such a token only goes back to the Vault that
  /// minted it: an endpoint (or role) change puts the updated
  /// provider's clients on another slot.
  async fn token(&self) -> mogh_error::anyhow::Result<SecretString> {
    let Some(key) = self.token_key() else {
      return self
        .token
        .get_or_try_init(|| self.acquire_token())
        .await
        .cloned();
    };
    LOGIN_TOKENS
      .get_or_mint(&key, || async {
        let login = self.login().await?;
        Ok(
          CachedToken::leased(
            login.client_token,
            Duration::from_secs(login.lease_duration),
          )
          .with_use_limit(login.num_uses > 0),
        )
      })
      .await
  }

  /// Drop the refused `token` from the shared slot if it is the
  /// token cached there (a newer one, logged in meanwhile by another
  /// client, is kept), unless it was minted within [FRESH_LOGIN].
  /// Whether a retry can get another token: false when this client
  /// does not share tokens, or the refused token is the cached one
  /// and fresh (a policy answer).
  async fn forget_reused_token(&self, token: &str) -> bool {
    let Some(key) = self.token_key() else {
      return false;
    };
    LOGIN_TOKENS
      .drop_token_unless_fresh(&key, token, FRESH_LOGIN)
      .await
  }

  /// Acquire a call token for this client alone: a login when the
  /// client makes one ([Vault::login_name]: AppRole with `role_id`,
  /// the JWT login with a workload identity token), otherwise the
  /// credential itself.
  async fn acquire_token(
    &self,
  ) -> mogh_error::anyhow::Result<SecretString> {
    if self.login_name().is_none() {
      return self
        .credential
        .value()
        .await
        .context("Failed to read Vault token");
    }
    Ok(self.login().await?.client_token)
  }

  /// Log in through `{auth_mount}/login`, in the namespace: the
  /// AppRole login with the role id and the secret id
  /// (`auth/approle/login` by default), or, with a workload
  /// identity token as the credential, the JWT login with the role
  /// and the token read from its file (`auth/kubernetes/login` by
  /// default: the Kubernetes and JWT auth methods take the same
  /// login). The `auth` of the answer: the client token, its lease
  /// duration and its use limit, for every login kind alike.
  async fn login(&self) -> mogh_error::anyhow::Result<LoginAuth> {
    let (body, what) = if self.credential.is_jwt() {
      let role =
        self.role.as_ref().context("Vault JWT login needs a role")?;
      let jwt = self
        .credential
        .value()
        .await
        .context("Failed to read the workload identity token")?;
      (
        json!({
          "role": role,
          "jwt": jwt.expose_secret(),
        }),
        "JWT",
      )
    } else {
      let role_id = self
        .role_id
        .as_ref()
        .context("Vault AppRole login needs a role id")?;
      let secret_id = self
        .credential
        .value()
        .await
        .context("Failed to read Vault AppRole secret id")?;
      (
        json!({
          "role_id": role_id,
          "secret_id": secret_id.expose_secret(),
        }),
        "AppRole",
      )
    };
    let mut request = http_client("Vault")?
      .post(format!("{}/v1/{}/login", self.endpoint, self.auth_mount))
      .json(&body);
    if let Some(namespace) = &self.namespace {
      request = request.header(NAMESPACE_HEADER, namespace);
    }
    let res: LoginResponse = send_json(
      request,
      VAULT,
      &format!("Vault {what} login failed"),
      "Failed to parse Vault login response",
      SMALL_ANSWER_CAP,
    )
    .await?;
    Ok(res.auth)
  }
}

/// Split a Path mode batch into the names a mapping may be asked
/// for and the ones it may not (see [valid_path_mode_name]). A
/// name is interpolated into the KV path, so
/// `${../team-b/db-password}` would otherwise read outside the
/// location the mapping scopes the environment to.
///
/// An invalid name never reaches the store and resolves as a
/// missing secret (the interpolation missing behaviors apply), so
/// a mistyped placeholder behaves the same as a name the store
/// does not hold. One warning per batch names them all.
/// `mapping_name` names the secret mapping in it.
///
/// Barbican Path mode needs none of this, since the name travels
/// as a query parameter and is exact-matched client-side.
fn split_path_names(
  names: &[String],
  mapping_name: &str,
) -> (Vec<String>, Vec<String>) {
  let (valid, invalid): (Vec<_>, Vec<_>) = names
    .iter()
    .cloned()
    .partition(|name| valid_path_mode_name(name));
  if !invalid.is_empty() {
    // Debug-quoted: a name may carry control characters, which
    // must not reach the log as they are.
    warn!(
      "Secret mapping '{mapping_name}' | {} secret name(s) are not \
      valid Vault KV names and were not requested (treated as \
      missing): {:?}",
      invalid.len(),
      invalid
    );
  }
  (valid, invalid)
}

/// What [valid_path_mode_name] refuses, for every message naming the
/// rule (a Path mode name, a mapping's path, a Vault key's location),
/// so none lists less than it refuses.
pub const PATH_RULE: &str = "empty, '.' or '..' path components, \
  '%', '?', '#', '\\' or control characters";

/// Whether a Path mode secret name may be interpolated into a KV
/// path under the mapping's location.
///
/// The name comes from a file's placeholder (any client that can
/// write an interpolated file picks it), and it goes into the KV
/// url. It must not be able to walk out of the location the
/// mapping scopes the environment to (`..`).
/// `url` resolves dot segments before the request leaves the
/// process (and Vault's Go mux cleans the path anyway), so
/// `${../team-b/db-password}` would read another team's mapping.
/// The url parser also reads '\' as '/' and drops TAB / LF / CR
/// before it resolves them (`..\team-b\db-password`,
/// `.<TAB>./team-b/db-password`), so '\' and control characters
/// are refused. Percent-encoding is not a fix for the same reason
/// (`%2e%2e` is a dot segment to the url parser), hence '%' is
/// refused outright, along with the '?' / '#' that would end the
/// path and start a query / fragment. ([Vault::kv_url] encodes
/// each component on top, so the url parser has nothing left to
/// re-interpret but a dot segment.)
///
/// Every '/'-separated component must be non-empty and be neither
/// "." nor ".." — nesting itself is fine (`ok/sub` is a legitimate
/// KV path): Path mode never *enumerates* nested names (see
/// [Vault::list_names]), but its remote state covers them (see
/// [Vault::path_states]).
pub fn valid_path_mode_name(name: &str) -> bool {
  !name.is_empty()
    && !name.contains(['%', '?', '#', '\\'])
    && !name.chars().any(char::is_control)
    && name
      .split('/')
      .all(|part| !part.is_empty() && part != "." && part != "..")
}

async fn dispatch(
  client: &reqwest::Client,
  method: reqwest::Method,
  url: &reqwest::Url,
  body: Option<&serde_json::Value>,
  token: &str,
  namespace: Option<&str>,
  hops: u8,
) -> mogh_error::anyhow::Result<reqwest::Response> {
  let mut request = client
    .request(method, url.clone())
    .header(TOKEN_HEADER, token)
    .header(cicada::HOPS_HEADER, hops.to_string())
    .header(cicada::VIA_HEADER, cicada::outbound_via());
  if let Some(namespace) = namespace {
    request = request.header(NAMESPACE_HEADER, namespace);
  }
  if let Some(body) = body {
    request = request.json(body);
  }
  send_request(request, VAULT).await
}

/// KV values are strings in practice; anything else is kept as
/// its compact JSON representation. Wiped on drop: these are the
/// secret values.
fn json_value(value: serde_json::Value) -> Zeroizing<String> {
  Zeroizing::new(match value {
    serde_json::Value::String(s) => s,
    value => value.to_string(),
  })
}

/// The answer of every login the client makes (AppRole, and the
/// Kubernetes / JWT login of a workload identity): Vault answers
/// them all with the same `auth` object.
#[derive(Deserialize)]
struct LoginResponse {
  auth: LoginAuth,
}

#[derive(Deserialize)]
struct LoginAuth {
  client_token: SecretString,
  /// Seconds the token is valid for; 0 when it has no lease.
  #[serde(default)]
  lease_duration: u64,
  /// How many requests Vault serves with the token before it
  /// revokes it (the role's `token_num_uses`); 0 for no limit.
  #[serde(default)]
  num_uses: u64,
}

#[derive(Deserialize)]
struct ReadKvResponse {
  data: ReadKvData,
}

#[derive(Deserialize)]
struct ListKvResponse {
  data: ListKvData,
}

#[derive(Deserialize)]
struct ListKvData {
  #[serde(default)]
  keys: Vec<String>,
}

#[derive(Deserialize)]
struct ReadKvMetadataResponse {
  data: ReadKvMetadata,
}

#[derive(Deserialize)]
struct ReadKvMetadata {
  #[serde(default)]
  updated_time: String,
  #[serde(default)]
  current_version: u64,
  /// Per version metadata, keyed by version number.
  #[serde(default)]
  versions: HashMap<String, KvVersionMetadata>,
}

#[derive(Deserialize, Default, Clone)]
struct KvVersionMetadata {
  #[serde(default)]
  deletion_time: String,
  #[serde(default)]
  destroyed: bool,
}

#[derive(Deserialize)]
struct ReadKvData {
  #[serde(default)]
  data: HashMap<String, serde_json::Value>,
}

#[cfg(test)]
mod tests {
  use super::*;

  fn test_vault(location: &str) -> Vault {
    Vault::new(
      "https://vault.example.com:8200",
      &format!("secret/{location}"),
      ProviderCredential::Inline("token".into()),
      None,
    )
    .unwrap()
  }

  #[test]
  fn kv_urls_mirror_data_reads() {
    let path = |location: &str, section: &str, name: Option<&str>| {
      test_vault(location)
        .kv_url(section, name)
        .map(|url| url.path().to_string())
    };
    // Map mode / key storage: the configured location itself.
    assert_eq!(
      path("sub/path", "data", None).unwrap(),
      "/v1/secret/data/sub/path"
    );
    assert_eq!(
      path("sub/path", "metadata", None).unwrap(),
      "/v1/secret/metadata/sub/path"
    );
    // Path mode: names under the location, or directly under the
    // mount when the location is empty.
    assert_eq!(
      path("sub", "data", Some("NAME")).unwrap(),
      "/v1/secret/data/sub/NAME"
    );
    assert_eq!(
      path("", "data", Some("NAME")).unwrap(),
      "/v1/secret/data/NAME"
    );
    assert_eq!(
      path("sub", "metadata", Some("ok/sub")).unwrap(),
      "/v1/secret/metadata/sub/ok/sub"
    );
    // The mount root, listed for an empty location.
    assert_eq!(
      path("", "metadata", None).unwrap(),
      "/v1/secret/metadata/"
    );
    // A name that would escape the location never becomes a url.
    assert!(path("sub", "data", Some("../x")).is_err());
  }

  /// A provider's `kv_mount` (D18) takes the whole path as the
  /// location under it, a nested mount included; without one the
  /// path's first segment is the mount, and no mount at all is no
  /// url.
  #[test]
  fn kv_urls_under_a_configured_mount() {
    let path = |kv_path: &str,
                kv_mount: Option<&str>,
                section: &str,
                name: Option<&str>| {
      Vault::with_settings(
        "https://vault.example.com:8200",
        kv_path,
        ProviderCredential::Inline("token".into()),
        None,
        VaultSettings {
          kv_mount,
          ..Default::default()
        },
      )
      .unwrap()
      .kv_url(section, name)
      .map(|url| url.path().to_string())
    };
    assert_eq!(
      path("app", Some("teams/a"), "data", None).unwrap(),
      "/v1/teams/a/data/app"
    );
    assert_eq!(
      path("/app/sub/", Some("teams/a"), "data", Some("db/pw"))
        .unwrap(),
      "/v1/teams/a/data/app/sub/db/pw"
    );
    assert_eq!(
      path("", Some("teams/a"), "metadata", None).unwrap(),
      "/v1/teams/a/metadata/"
    );
    assert_eq!(
      path("teams/a", None, "data", None).unwrap(),
      "/v1/teams/data/a"
    );
    assert!(path("", None, "data", Some("x")).is_err());
    // The stored location of a key: the path as configured.
    for (kv_path, kv_mount) in
      [("app/key", Some("teams/a")), ("secret/app/key", None)]
    {
      let vault = Vault::with_settings(
        "https://vault.example.com:8200",
        &format!("/{kv_path}/"),
        ProviderCredential::Inline("token".into()),
        None,
        VaultSettings {
          kv_mount,
          ..Default::default()
        },
      )
      .unwrap();
      assert_eq!(vault.kv_location(), kv_path);
    }
  }

  /// D19 (C5-13): a Path mode state walks the location's folders,
  /// breadth first, a nested name by its path under the location;
  /// a folder no placeholder can name is not walked; past a bound
  /// the walk fails, naming the bound (the fingerprint then turns
  /// volatile).
  #[tokio::test]
  async fn path_state_walks_are_bounded() {
    use crate::db::tests::cicada_mock::MockCore;
    use axum::http::StatusCode;
    let mock = MockCore::start().await;
    let vault = Vault::new(
      &mock.endpoint(),
      "secret/app",
      ProviderCredential::Inline("hvs.token".into()),
      None,
    )
    .unwrap();
    let script = || {
      for (path, keys) in [
        ("/v1/secret/metadata/app", r#"["A", "db/", "a%b/"]"#),
        ("/v1/secret/metadata/app/db", r#"["password", "x/"]"#),
        ("/v1/secret/metadata/app/db/x", r#"["y"]"#),
      ] {
        mock.script(
          path,
          StatusCode::OK,
          &format!(r#"{{"data": {{"keys": {keys}}}}}"#),
        );
      }
    };
    let walk = |entries, depth, path_bytes| {
      vault.path_state_names(
        "m",
        WalkBounds {
          entries,
          depth,
          path_bytes,
        },
      )
    };

    script();
    let mut names = walk(100, 2, 1 << 20).await.unwrap();
    names.sort();
    assert_eq!(names, ["A", "db/password", "db/x/y"]);
    // Never listed: the folder no placeholder could name.
    assert!(
      mock
        .seen()
        .iter()
        .all(|request| !request.path.contains("a%25b"))
    );

    for (bounds, refused) in [
      ((100, 1, 1 << 20), "deeper than 1 folders"),
      ((4, 2, 1 << 20), "more than 4 entries"),
      ((100, 2, 8), "more than 8 bytes"),
    ] {
      script();
      let error = format!(
        "{:#}",
        walk(bounds.0, bounds.1, bounds.2).await.unwrap_err()
      );
      assert!(error.contains(refused), "{error}");
    }
  }

  /// D18 (C5-6): a namespaced Vault with nested mounts (HCP Vault
  /// Dedicated serves under the `admin` namespace; here a KV v2
  /// engine at `teams/a` and an AppRole method at
  /// `auth/team-approle`). Every request carries
  /// `X-Vault-Namespace`, the AppRole login included; the KV urls
  /// are under the configured mount, and the login goes to the
  /// configured auth mount. A client without settings sends no
  /// namespace and logs in at `auth/approle`.
  /// A 508 from the endpoint is the Cicada provider chain's hop
  /// limit somewhere past it (only a Cicada Core answers one):
  /// typed, so the chain fails the way one through the native api
  /// does, and the failure is never cached as the remote's.
  #[tokio::test]
  async fn remote_hop_limit_is_typed() {
    use crate::db::tests::cicada_mock::MockCore;
    let mock = MockCore::start().await;
    mock.script(
      "/v1/secret/data/app/X",
      axum::http::StatusCode::LOOP_DETECTED,
      r#"{"errors":["Cicada provider chain exceeds 3 hops"]}"#,
    );
    let vault = Vault::new(
      &mock.endpoint(),
      "secret/app",
      ProviderCredential::Inline("token".into()),
      None,
    )
    .unwrap();
    let err =
      vault.fetch_value("X", DEFAULT_FIELD).await.unwrap_err();
    assert!(cicada::is_hop_limit(&err), "{err:#}");
  }

  /// What the client sends as the Cicada provider hop count: the
  /// request's own plus one, past the limit as well (the Core at
  /// the other end refuses it, a Vault ignores it).
  #[tokio::test]
  async fn hop_count_follows_the_request() {
    use crate::db::tests::cicada_mock::MockCore;
    let mock = MockCore::start().await;
    let vault = Vault::new(
      &mock.endpoint(),
      "secret/app",
      ProviderCredential::Inline("token".into()),
      None,
    )
    .unwrap();
    for (hops, expected) in [(0, "1"), (2, "3"), (8, "9")] {
      cicada::with_chain(
        hops,
        vec![String::from("coreA")],
        vault.fetch_value("X", DEFAULT_FIELD),
      )
      .await
      .ok();
      let seen = mock.seen_at("/v1/secret/data/app/X");
      let last = seen.last().unwrap();
      assert_eq!(
        last.header("x-cicada-hops"),
        Some(expected),
        "{hops}"
      );
      // And the chain of Core ids, this Core appended.
      assert_eq!(
        last.header("x-cicada-via"),
        Some(format!("coreA,{}", crate::config::core_id()).as_str()),
        "{hops}"
      );
    }
  }

  #[tokio::test]
  async fn namespaced_vaults_with_nested_mounts() {
    use crate::db::tests::cicada_mock::MockCore;
    use axum::http::StatusCode;
    let mock = MockCore::start().await;
    let ok = |path: &str, body: &str| {
      mock.script(path, StatusCode::OK, body);
    };
    ok(
      "/v1/auth/team-approle/login",
      r#"{"auth": {"client_token": "hvs.ns", "lease_duration": 60}}"#,
    );
    ok(
      "/v1/teams/a/data/app/db/password",
      r#"{"data": {"data": {"value": "nested"}}}"#,
    );
    ok("/v1/teams/a/data/app", r#"{"data": {"data": {"A": "1"}}}"#);
    ok(
      "/v1/teams/a/metadata/app",
      r#"{"data": {"keys": ["A", "db/"]}}"#,
    );
    ok("/v1/auth/token/lookup-self", r#"{"data": {}}"#);
    let vault = Vault::with_settings(
      &mock.endpoint(),
      "app",
      ProviderCredential::Inline("secret-id".into()),
      Some(String::from("role")),
      VaultSettings {
        namespace: Some("admin/team-a"),
        kv_mount: Some("teams/a"),
        auth_mount: Some("auth/team-approle"),
        role: None,
      },
    )
    .unwrap();
    let value = vault
      .fetch_value("db/password", DEFAULT_FIELD)
      .await
      .unwrap();
    assert_eq!(value.as_deref().map(String::as_str), Some("nested"));
    let map = vault.fetch_map().await.unwrap();
    assert_eq!(map["A"].as_str(), "1");
    assert_eq!(vault.list_names().await.unwrap(), ["A"]);
    vault.probe().await.unwrap();

    let seen = mock.seen();
    assert_eq!(seen.len(), 5, "{seen:#?}");
    for request in &seen {
      assert_eq!(
        request.header("x-vault-namespace"),
        Some("admin/team-a"),
        "{} {}",
        request.method,
        request.path
      );
      // Every request but the login carries the Cicada provider
      // hop count: the endpoint may be another Core's Vault
      // compatible API, which resolves mappings of its own.
      assert_eq!(
        request.header("x-cicada-hops"),
        (!request.path.ends_with("/login")).then_some("1"),
        "{} {}",
        request.method,
        request.path
      );
    }
    assert_eq!(mock.seen_at("/v1/auth/team-approle/login").len(), 1);
    assert_eq!(
      mock.seen_at("/v1/teams/a/data/app/db/password")[0]
        .header("x-vault-token"),
      Some("hvs.ns")
    );

    // The defaults: no namespace, the login at `auth/approle`.
    let defaults = MockCore::start().await;
    defaults.script(
      "/v1/auth/approle/login",
      StatusCode::OK,
      r#"{"auth": {"client_token": "hvs.root"}}"#,
    );
    defaults.script(
      "/v1/auth/token/lookup-self",
      StatusCode::OK,
      "{}",
    );
    Vault::new(
      &defaults.endpoint(),
      "secret/app",
      ProviderCredential::Inline("secret-id".into()),
      Some(String::from("role")),
    )
    .unwrap()
    .probe()
    .await
    .unwrap();
    let seen = defaults.seen();
    assert_eq!(
      seen.iter().map(|r| r.path.as_str()).collect::<Vec<_>>(),
      ["/v1/auth/approle/login", "/v1/auth/token/lookup-self"]
    );
    assert!(
      seen.iter().all(|r| r.header("x-vault-namespace").is_none())
    );
  }

  /// Whatever a name holds, the url it is read at stays under the
  /// mapping's location: refused, or one more path below it.
  #[test]
  fn kv_urls_stay_under_the_location() {
    let vault = test_vault("team-a");
    for name in [
      "ok",
      "ok/sub",
      "db password",
      "pässword",
      "...",
      "..\\team-b\\db-password",
      "a\\..\\..\\b",
      "..\\..\\..\\kv2\\data\\x",
      ".\t./team-b/db-password",
      ".\n./x",
      ".\r./x",
      "x/..\u{1}",
      "x/.. ",
      "%2e%2e/x",
      "a?list=true",
      "a#b",
      "../team-b/db-password",
    ] {
      for section in ["data", "metadata"] {
        let Ok(url) = vault.kv_url(section, Some(name)) else {
          assert!(!valid_path_mode_name(name), "{name:?}");
          continue;
        };
        let prefix = format!("/v1/secret/{section}/team-a/");
        assert!(
          url.path().starts_with(&prefix)
            && url.path().len() > prefix.len(),
          "{name:?} -> {url}"
        );
        assert_eq!(url.query(), None, "{name:?} -> {url}");
        assert_eq!(url.fragment(), None, "{name:?} -> {url}");
      }
    }
  }

  #[test]
  fn path_mode_names_stay_under_the_location() {
    // Plain names and legitimate nesting.
    assert!(valid_path_mode_name("ok"));
    assert!(valid_path_mode_name("ok/sub"));
    assert!(valid_path_mode_name("db-password"));
    // Traversal, in every shape it could take.
    assert!(!valid_path_mode_name("../x"));
    assert!(!valid_path_mode_name("a/../b"));
    assert!(!valid_path_mode_name(".."));
    assert!(!valid_path_mode_name("a/./b"));
    assert!(!valid_path_mode_name("a//b"));
    assert!(!valid_path_mode_name("/a"));
    assert!(!valid_path_mode_name("a/"));
    assert!(!valid_path_mode_name(""));
    // Percent-encoding is not a way around it (Vault's mux cleans
    // the decoded path), and no name may open a query / fragment.
    assert!(!valid_path_mode_name("%2e%2e"));
    assert!(!valid_path_mode_name("a?list=true"));
    assert!(!valid_path_mode_name("a#b"));
  }

  /// The url parser reads `\` as `/` and drops TAB / LF / CR (and
  /// trims C0 controls off the url's ends) before it resolves dot
  /// segments: names carrying them walk out of the location too.
  #[test]
  fn path_mode_names_refuse_backslashes_and_controls() {
    for name in [
      "..\\team-b\\db-password",
      "a\\..\\..\\b",
      "..\\..\\..\\kv2\\data\\x",
      ".\t./team-b/db-password",
      ".\n./x",
      ".\r./x",
      "ok/.\r\n./x",
      "x/..\u{1}",
      "a\u{7f}b",
      "a\u{85}b",
    ] {
      assert!(!valid_path_mode_name(name), "{name:?}");
    }
  }

  /// Names that escape the location are split off a Path mode
  /// batch (never requested, resolved as missing).
  #[test]
  fn path_mode_batches_split_off_invalid_names() {
    let names = [
      "ok",
      "ok/sub",
      "../team-b/db-password",
      "a//b",
      "a/./b",
      "%2e%2e",
    ]
    .map(String::from);
    let (valid, invalid) = split_path_names(&names, "vault-prod");
    assert_eq!(valid, vec!["ok", "ok/sub"]);
    assert_eq!(
      invalid,
      vec!["../team-b/db-password", "a//b", "a/./b", "%2e%2e"]
    );
  }

  /// A redirect within the endpoint's origin (same scheme, host and
  /// port) is followed, the token along, a few hops at most.
  #[tokio::test]
  async fn same_origin_redirects_are_followed() {
    use crate::db::tests::cicada_mock::MockCore;
    let vault_mock = MockCore::start().await;
    vault_mock.script_with_headers(
      "/v1/secret/data/team-a/x",
      axum::http::StatusCode::TEMPORARY_REDIRECT,
      &[(
        "location",
        &format!(
          "{}/v1/secret/data/team-a/moved",
          vault_mock.endpoint()
        ),
      )],
      "",
    );
    vault_mock.script(
      "/v1/secret/data/team-a/moved",
      axum::http::StatusCode::OK,
      r#"{"data": {"data": {"value": "followed"}}}"#,
    );
    let vault = Vault::new(
      &vault_mock.endpoint(),
      "secret/team-a",
      ProviderCredential::Inline("hvs.token".into()),
      None,
    )
    .unwrap();
    let value = vault.fetch_value("x", DEFAULT_FIELD).await.unwrap();
    assert_eq!(
      value.as_deref().map(String::as_str),
      Some("followed")
    );
    let followed = vault_mock.seen_at("/v1/secret/data/team-a/moved");
    assert_eq!(followed.len(), 1);
    assert_eq!(
      followed[0].header("x-vault-token"),
      Some("hvs.token")
    );

    // A loop stops after MAX_REDIRECTS hops.
    use crate::clients::MAX_REDIRECTS;
    for _ in 0..=MAX_REDIRECTS {
      vault_mock.script_redirect(
        "/v1/secret/data/team-a/loop",
        &format!(
          "{}/v1/secret/data/team-a/loop",
          vault_mock.endpoint()
        ),
      );
    }
    let error = format!(
      "{:#}",
      vault.fetch_value("loop", DEFAULT_FIELD).await.unwrap_err()
    );
    assert!(error.contains("redirect"), "{error}");
    assert_eq!(
      vault_mock.seen_at("/v1/secret/data/team-a/loop").len(),
      MAX_REDIRECTS + 1
    );
  }

  /// A redirect to another origin is never followed: reqwest
  /// carries a custom header such as the Vault token to any host
  /// (and re-sends a 307 POST body, the AppRole secret id), so the
  /// target must see nothing, and the error asks for the endpoint's
  /// final address.
  #[tokio::test]
  async fn cross_origin_redirects_are_refused_and_never_followed() {
    use crate::db::tests::cicada_mock::MockCore;
    let vault_mock = MockCore::start().await;
    let target = MockCore::start().await;
    let to = |path: &str| format!("{}{path}", target.endpoint());

    vault_mock.script_redirect(
      "/v1/secret/data/team-a/x",
      &to("/v1/secret/data/team-a/x"),
    );
    let vault = Vault::new(
      &vault_mock.endpoint(),
      "secret/team-a",
      ProviderCredential::Inline("hvs.token".into()),
      None,
    )
    .unwrap();
    let error = format!(
      "{:#}",
      vault.fetch_value("x", DEFAULT_FIELD).await.unwrap_err()
    );
    assert!(error.contains("redirect"), "{error}");

    vault_mock.script_with_headers(
      "/v1/auth/approle/login",
      axum::http::StatusCode::TEMPORARY_REDIRECT,
      &[("location", &to("/v1/auth/approle/login"))],
      "",
    );
    let approle = Vault::new(
      &vault_mock.endpoint(),
      "secret/team-a",
      ProviderCredential::Inline("secret-id".into()),
      Some(String::from("role")),
    )
    .unwrap();
    let error = format!("{:#}", approle.probe().await.unwrap_err());
    assert!(error.contains("redirect"), "{error}");

    assert!(target.seen().is_empty(), "{:#?}", target.seen());
  }

  /// Answers are read up to a cap, error bodies only as far as
  /// they are echoed: an endless body (a hostile or broken endpoint)
  /// fails fast instead of being buffered until the client timeout.
  #[tokio::test]
  async fn endless_answers_are_cut_off() {
    use crate::db::tests::cicada_mock::MockCore;
    const IN_TIME: Duration = Duration::from_secs(10);
    let mock = MockCore::start().await;
    let vault = Vault::new(
      &mock.endpoint(),
      "secret/team-a",
      ProviderCredential::Inline("hvs.token".into()),
      None,
    )
    .unwrap();

    mock.script_stream(
      "/v1/secret/data/team-a/x",
      64 << 10,
      usize::MAX,
    );
    let error = tokio::time::timeout(
      IN_TIME,
      vault.fetch_value("x", DEFAULT_FIELD),
    )
    .await
    .expect("cut off, not read to the end")
    .unwrap_err();
    assert!(format!("{error:#}").contains("exceeds"), "{error:#}");

    mock.script_stream_status(
      "/v1/auth/token/lookup-self",
      axum::http::StatusCode::INTERNAL_SERVER_ERROR,
      64 << 10,
      usize::MAX,
    );
    let error = format!(
      "{:#}",
      tokio::time::timeout(IN_TIME, vault.probe())
        .await
        .expect("cut off, not read to the end")
        .unwrap_err()
    );
    assert!(error.contains("500"), "{error}");
    assert!(error.ends_with("... (truncated)"), "{error}");
    assert!(error.len() < 2048, "{}", error.len());
  }

  /// A transport error names no url: the endpoint is admin-only
  /// config, and the KV path names the location and the secret,
  /// while these errors reach every reader of the interpolated file
  /// and the audit log.
  #[tokio::test]
  async fn transport_errors_carry_no_url() {
    for role_id in [None, Some(String::from("role"))] {
      let vault = Vault::new(
        "http://127.0.0.1:1",
        "secret/team-a",
        ProviderCredential::Inline("hvs.token".into()),
        role_id,
      )
      .unwrap();
      let error = format!(
        "{:#}",
        vault
          .fetch_value("DB_PASSWORD", DEFAULT_FIELD)
          .await
          .unwrap_err()
      );
      assert!(
        error.contains("Failed to reach Vault endpoint"),
        "{error}"
      );
      for leak in ["127.0.0.1", "team-a", "DB_PASSWORD", "/v1/"] {
        assert!(!error.contains(leak), "{leak}: {error}");
      }
    }
  }

  /// An answer of the wrong shape (eg. a KV v1 mount configured as
  /// v2, whose secret has a `data` field) fails without quoting the
  /// answer: a type error would echo the secret value in it.
  #[tokio::test]
  async fn misshaped_answers_are_never_echoed() {
    use crate::db::tests::cicada_mock::MockCore;
    let mock = MockCore::start().await;
    let vault = Vault::new(
      &mock.endpoint(),
      "secret/team-a",
      ProviderCredential::Inline("hvs.token".into()),
      None,
    )
    .unwrap();
    for body in [
      r#"{"data": {"data": "supersecretvalue"}}"#,
      r#"{"data": "supersecretvalue"}"#,
      r#""supersecretvalue""#,
    ] {
      mock.script(
        "/v1/secret/data/team-a/x",
        axum::http::StatusCode::OK,
        body,
      );
      let error = format!(
        "{:#}",
        vault.fetch_value("x", DEFAULT_FIELD).await.unwrap_err()
      );
      assert!(
        error.starts_with("Failed to parse Vault KV response"),
        "{error}"
      );
      assert!(!error.contains("supersecretvalue"), "{error}");
    }
  }

  /// The shared AppRole token slot of the client, when it shares.
  fn token_slot(vault: &Vault) -> Option<crate::clients::TokenSlot> {
    vault.token_key().map(|key| LOGIN_TOKENS.slot(&key))
  }

  #[tokio::test]
  async fn token_reuse_is_per_provider_and_forgettable() {
    let vault = |key: Option<&str>, role_id: Option<&str>| {
      let mut vault = Vault::new(
        "",
        "secret",
        ProviderCredential::Inline("secret-id".into()),
        role_id.map(str::to_string),
      )
      .unwrap();
      vault.token_cache_key = key.map(str::to_string);
      vault
    };
    // Static token clients and clients without a cache key never
    // share.
    assert!(token_slot(&vault(Some("p"), None)).is_none());
    assert!(token_slot(&vault(None, Some("r"))).is_none());
    assert!(!vault(None, Some("r")).forget_reused_token("t").await);
    let shared = vault(Some("test-provider"), Some("r"));
    let slot = token_slot(&shared).unwrap();
    // Minted past the fresh login window.
    let minted_at = std::time::Instant::now()
      .checked_sub(FRESH_LOGIN * 2)
      .unwrap();
    *slot.lock().await = Some(CachedToken {
      token: SecretString::from(String::from("t")),
      expires_at: None,
      minted_at,
      use_limited: false,
    });
    // Another client of the provider sees the token; a rejected
    // stale token leaves a newer one in place, a rejected current
    // one is dropped for a fresh login.
    let other = vault(Some("test-provider"), Some("r"));
    assert_eq!(other.token().await.unwrap().expose_secret(), "t");
    assert!(other.forget_reused_token("stale").await);
    assert_eq!(
      slot.lock().await.as_ref().unwrap().token.expose_secret(),
      "t"
    );
    assert!(other.forget_reused_token("t").await);
    assert!(slot.lock().await.is_none());
    // A current one minted moments ago is kept: no retry (a policy
    // answer).
    *slot.lock().await = Some(CachedToken {
      token: SecretString::from(String::from("fresh")),
      expires_at: None,
      minted_at: std::time::Instant::now(),
      use_limited: false,
    });
    assert!(!other.forget_reused_token("fresh").await);
    assert_eq!(
      slot.lock().await.as_ref().unwrap().token.expose_secret(),
      "fresh"
    );
    // Provider writes drop the slot itself.
    forget_token("test-provider");
    assert!(!LOGIN_TOKENS.any(|key| key.provider == "test-provider"));
  }

  /// An AppRole login answering a lease no clock can hold (a
  /// hostile or broken Vault, or anything on the path of a plain
  /// http endpoint) is reused for a capped lease: the read goes
  /// through, the login's task never panics.
  #[tokio::test]
  async fn absurd_leases_never_panic_the_login() {
    use crate::db::tests::cicada_mock::MockCore;
    let vault_mock = MockCore::start().await;
    vault_mock.script(
      "/v1/auth/approle/login",
      axum::http::StatusCode::OK,
      r#"{"auth": {"client_token": "hvs.leased", "lease_duration": 18446744073709551615}}"#,
    );
    vault_mock.script(
      "/v1/secret/data/team-a/x",
      axum::http::StatusCode::OK,
      r#"{"data": {"data": {"value": "read"}}}"#,
    );
    let mut vault = Vault::new(
      &vault_mock.endpoint(),
      "secret/team-a",
      ProviderCredential::Inline("secret-id".into()),
      Some(String::from("role")),
    )
    .unwrap();
    vault.token_cache_key = Some(String::from("leased-provider"));
    let value = vault.fetch_value("x", DEFAULT_FIELD).await.unwrap();
    assert_eq!(value.as_deref().map(String::as_str), Some("read"));
    let read = vault_mock.seen_at("/v1/secret/data/team-a/x");
    assert_eq!(read[0].header("x-vault-token"), Some("hvs.leased"));
    // Cached for the capped lease.
    let expires_at = token_slot(&vault)
      .unwrap()
      .lock()
      .await
      .as_ref()
      .and_then(|token| token.expires_at)
      .expect("cached with an expiry");
    assert!(
      expires_at.saturating_duration_since(std::time::Instant::now())
        <= crate::clients::MAX_TOKEN_LEASE
    );
    forget_token("leased-provider");
  }

  /// A 403 for a token logged in moments ago is the policy's
  /// answer: no second login, and the token stays (two refusals in
  /// a row cost one login). A 403 for an older token is its
  /// revocation: dropped, logged in again, retried once.
  #[tokio::test]
  async fn policy_denials_of_fresh_tokens_log_in_once() {
    use crate::db::tests::cicada_mock::MockCore;
    use axum::http::StatusCode;
    let mock = MockCore::start().await;
    let login = |token: &str| {
      mock.script(
        "/v1/auth/approle/login",
        StatusCode::OK,
        &format!(
          r#"{{"auth": {{"client_token": "{token}", "lease_duration": 3600}}}}"#
        ),
      )
    };
    let denied = || {
      mock.script(
        "/v1/secret/data/team-a/x",
        StatusCode::FORBIDDEN,
        r#"{"errors": ["permission denied"]}"#,
      )
    };
    login("hvs.first");
    denied();
    denied();
    let mut vault = Vault::new(
      &mock.endpoint(),
      "secret/team-a",
      ProviderCredential::Inline("secret-id".into()),
      Some(String::from("role")),
    )
    .unwrap();
    vault.token_cache_key = Some(String::from("policy-provider"));
    for _ in 0..2 {
      let error = format!(
        "{:#}",
        vault.fetch_value("x", DEFAULT_FIELD).await.unwrap_err()
      );
      assert!(error.contains("403"), "{error}");
    }
    assert_eq!(mock.seen_at("/v1/auth/approle/login").len(), 1);
    assert_eq!(mock.seen_at("/v1/secret/data/team-a/x").len(), 2);

    // The same token past the window: a refusal drops it, the
    // retry logs in and reads.
    token_slot(&vault)
      .unwrap()
      .lock()
      .await
      .as_mut()
      .unwrap()
      .minted_at = std::time::Instant::now()
      .checked_sub(FRESH_LOGIN * 2)
      .unwrap();
    denied();
    login("hvs.second");
    mock.script(
      "/v1/secret/data/team-a/x",
      StatusCode::OK,
      r#"{"data": {"data": {"value": "read"}}}"#,
    );
    let value = vault.fetch_value("x", DEFAULT_FIELD).await.unwrap();
    assert_eq!(value.as_deref().map(String::as_str), Some("read"));
    assert_eq!(mock.seen_at("/v1/auth/approle/login").len(), 2);
    let reads = mock.seen_at("/v1/secret/data/team-a/x");
    assert_eq!(
      reads.last().unwrap().header("x-vault-token"),
      Some("hvs.second")
    );
    forget_token("policy-provider");
  }

  /// A role with `token_num_uses` (AppRole, and the Kubernetes / JWT
  /// login of a workload identity alike): Vault revokes the shared
  /// token once its uses are spent, which the calls of a provider do
  /// within seconds. Its 403 is that end, not a policy answer, so it
  /// drops the token and the retry logs in again, however fresh the
  /// token is (a token without a use limit keeps the minute, see
  /// [policy_denials_of_fresh_tokens_log_in_once]).
  #[tokio::test]
  async fn use_limited_tokens_log_in_again_when_refused() {
    use crate::db::tests::cicada_mock::MockCore;
    use axum::http::StatusCode;
    let dir = std::env::temp_dir().join(format!(
      "cicada-vault-num-uses-{}",
      uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let token_file = dir.join("token");
    std::fs::write(&token_file, "eyJ.projected.token\n").unwrap();
    for jwt in [false, true] {
      let mock = MockCore::start().await;
      let (login_path, provider) = if jwt {
        ("/v1/auth/kubernetes/login", "num-uses-jwt")
      } else {
        ("/v1/auth/approle/login", "num-uses-approle")
      };
      let login = |token: &str| {
        mock.script(
          login_path,
          StatusCode::OK,
          &format!(
            r#"{{"auth": {{"client_token": "{token}", "lease_duration": 3600, "num_uses": 2}}}}"#
          ),
        )
      };
      let read = |status: StatusCode| {
        mock.script(
          "/v1/secret/data/team-a/x",
          status,
          if status == StatusCode::OK {
            r#"{"data": {"data": {"value": "read"}}}"#
          } else {
            r#"{"errors": ["permission denied"]}"#
          },
        )
      };
      login("hvs.first");
      read(StatusCode::OK);
      // The first token's uses are spent: Vault refuses it.
      read(StatusCode::FORBIDDEN);
      login("hvs.second");
      read(StatusCode::OK);
      let mut vault = if jwt {
        Vault::with_settings(
          &mock.endpoint(),
          "secret/team-a",
          ProviderCredential::Jwt(
            token_file.to_string_lossy().to_string(),
          ),
          None,
          VaultSettings {
            role: Some("cicada"),
            ..Default::default()
          },
        )
      } else {
        Vault::new(
          &mock.endpoint(),
          "secret/team-a",
          ProviderCredential::Inline("secret-id".into()),
          Some(String::from("role")),
        )
      }
      .unwrap();
      vault.token_cache_key = Some(String::from(provider));
      for _ in 0..2 {
        let value =
          vault.fetch_value("x", DEFAULT_FIELD).await.unwrap();
        assert_eq!(
          value.as_deref().map(String::as_str),
          Some("read"),
          "{provider}"
        );
      }
      // The refusal came seconds after the first login, and still
      // made the second one: the token was use limited.
      assert_eq!(mock.seen_at(login_path).len(), 2, "{provider}");
      let reads = mock.seen_at("/v1/secret/data/team-a/x");
      assert_eq!(
        reads
          .iter()
          .map(|read| read.header("x-vault-token"))
          .collect::<Vec<_>>(),
        [Some("hvs.first"), Some("hvs.first"), Some("hvs.second")],
        "{provider}"
      );
      assert!(
        token_slot(&vault)
          .unwrap()
          .lock()
          .await
          .as_ref()
          .is_some_and(|token| token.use_limited),
        "{provider}"
      );
      forget_token(provider);
    }
    std::fs::remove_dir_all(&dir).unwrap();
  }

  /// A token is bound to where it was minted: a client of the same
  /// provider at another endpoint (the provider moved, while a
  /// client built from the old record kept logging in at the old
  /// one) or with another role id never gets it, and a provider
  /// write drops the tokens of every endpoint.
  #[tokio::test]
  async fn token_reuse_is_bound_to_endpoint_and_role() {
    let vault = |endpoint: &str, role_id: &str| {
      Vault::new(
        endpoint,
        "secret",
        ProviderCredential::Inline("secret-id".into()),
        Some(role_id.to_string()),
      )
      .map(|mut vault| {
        vault.token_cache_key = Some(String::from("moved-provider"));
        vault
      })
      .unwrap()
    };
    let old = vault("https://old.example", "r");
    *token_slot(&old).unwrap().lock().await = Some(CachedToken {
      token: SecretString::from(String::from("old-token")),
      expires_at: None,
      minted_at: std::time::Instant::now(),
      use_limited: false,
    });
    // Same endpoint (normalized) and role: shared.
    let same = vault("https://old.example/", "r");
    assert_eq!(
      same.token().await.unwrap().expose_secret(),
      "old-token"
    );
    // The moved provider's client has its own, empty slot: it
    // would log in at its own endpoint, never reuse the old token.
    // So has one logging in another namespace or at another AppRole
    // mount (D18): Vault refuses a token outside its namespace.
    let configured = |settings: VaultSettings<'_>| {
      let mut vault = Vault::with_settings(
        "https://old.example",
        "secret",
        ProviderCredential::Inline("secret-id".into()),
        Some(String::from("r")),
        settings,
      )
      .unwrap();
      vault.token_cache_key = Some(String::from("moved-provider"));
      vault
    };
    for other in [
      vault("https://new.example", "r"),
      vault("https://old.example", "r2"),
      configured(VaultSettings {
        namespace: Some("admin"),
        ..Default::default()
      }),
      configured(VaultSettings {
        auth_mount: Some("auth/other-approle"),
        ..Default::default()
      }),
    ] {
      assert!(token_slot(&other).unwrap().lock().await.is_none());
    }
    // Spelled out, the default AppRole mount is the same slot.
    assert_eq!(
      configured(VaultSettings {
        auth_mount: Some(DEFAULT_APPROLE_MOUNT),
        ..Default::default()
      })
      .token()
      .await
      .unwrap()
      .expose_secret(),
      "old-token"
    );
    forget_token("moved-provider");
    assert!(
      !LOGIN_TOKENS.any(|key| key.provider == "moved-provider")
    );
  }

  /// A workload identity token as the credential: the JWT login at
  /// the Kubernetes auth mount by default (another when configured)
  /// with the role and the token read from its file, the client
  /// token then serving the calls; without a role nothing is sent.
  #[tokio::test]
  async fn jwt_login_reads_the_token_file() {
    use crate::db::tests::cicada_mock::MockCore;
    use axum::http::StatusCode;
    let mock = MockCore::start().await;
    let dir = std::env::temp_dir().join(format!(
      "cicada-vault-jwt-{}",
      uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let token_file = dir.join("token");
    std::fs::write(&token_file, "eyJ.projected.token\n").unwrap();
    let jwt = || {
      ProviderCredential::Jwt(
        token_file.to_string_lossy().to_string(),
      )
    };
    mock.script(
      "/v1/auth/kubernetes/login",
      StatusCode::OK,
      r#"{"auth": {"client_token": "hvs.k8s", "lease_duration": 60}}"#,
    );
    mock.script("/v1/auth/token/lookup-self", StatusCode::OK, "{}");
    let vault = Vault::with_settings(
      &mock.endpoint(),
      "",
      jwt(),
      None,
      VaultSettings {
        role: Some("cicada"),
        ..Default::default()
      },
    )
    .unwrap();
    vault.probe().await.unwrap();
    let login = mock.seen_at("/v1/auth/kubernetes/login");
    assert_eq!(login.len(), 1);
    assert_eq!(
      serde_json::from_slice::<serde_json::Value>(&login[0].body)
        .unwrap(),
      serde_json::json!({ "role": "cicada", "jwt": "eyJ.projected.token" })
    );
    let lookup = mock.seen_at("/v1/auth/token/lookup-self");
    assert_eq!(lookup[0].header("x-vault-token"), Some("hvs.k8s"));

    // The configured auth mount, in the namespace.
    mock.script(
      "/v1/auth/jwt/login",
      StatusCode::OK,
      r#"{"auth": {"client_token": "hvs.jwt", "lease_duration": 60}}"#,
    );
    mock.script("/v1/auth/token/lookup-self", StatusCode::OK, "{}");
    let vault = Vault::with_settings(
      &mock.endpoint(),
      "",
      jwt(),
      None,
      VaultSettings {
        role: Some("cicada"),
        auth_mount: Some("auth/jwt"),
        namespace: Some("admin"),
        ..Default::default()
      },
    )
    .unwrap();
    vault.probe().await.unwrap();
    let login = mock.seen_at("/v1/auth/jwt/login");
    assert_eq!(login.len(), 1);
    assert_eq!(login[0].header(NAMESPACE_HEADER), Some("admin"));

    // Without a role, nothing is sent.
    let vault = Vault::with_settings(
      &mock.endpoint(),
      "",
      jwt(),
      None,
      VaultSettings::default(),
    )
    .unwrap();
    let error = format!("{:#}", vault.probe().await.unwrap_err());
    assert!(error.contains("needs a role"), "{error}");
    assert_eq!(mock.seen_at("/v1/auth/kubernetes/login").len(), 1);
    std::fs::remove_dir_all(&dir).unwrap();
  }
}
