//! Client for the Bitwarden / Vaultwarden Password Manager REST
//! API, used to resolve secret provider values during
//! interpolation and to store / fetch the master key of Bitwarden
//! kind encryption keys as a vault item.
//!
//! The vault is end to end encrypted: the server only ever holds
//! ciphertext. Core logs in with a personal API key (the
//! `client_credentials` grant, which bypasses 2FA and new-device
//! verification, so a headless login works), derives the account
//! master key from the master password ([crypto]), unwraps the
//! user key, the RSA private key and the organization keys, and
//! decrypts items locally. Secret provider clients share one
//! [Session] per provider (the key derivation is the expensive
//! part of a login), and the decrypted vault is held as one
//! snapshot per session, refreshed when the account revision date
//! moves — so N mappings on one provider cost one sync.

pub mod crypto;

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use axum::http::StatusCode;
use cicada_client::entities::{
  key_provider::KeyProviderRecord,
  secret_provider::SecretProviderRecord,
};
use dashmap::DashMap;
use mogh_encryption::Zeroizing;
use mogh_error::AddStatusCodeError as _;
use mogh_error::anyhow::{Context as _, anyhow, bail};
use secrecy::{ExposeSecret as _, SecretString};
use std::future::Future;

use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;

use crate::clients::{
  KeyCredential, ProviderCredential, ensure_success, http_client,
};
use crypto::{EncString, Kdf, PrivateKey, SymmetricKey};

/// Bitwarden device type `SDK`, sent with the login.
const DEVICE_TYPE: &str = "21";
const DEVICE_NAME: &str = "cicada-core";
pub(super) const USER_AGENT: &str =
  concat!("cicada-core/", env!("CARGO_PKG_VERSION"));

/// Vault item (cipher) types.
const ITEM_LOGIN: u8 = 1;
const ITEM_SECURE_NOTE: u8 = 2;
/// Custom field types.
const FIELD_TEXT: u8 = 0;
const FIELD_HIDDEN: u8 = 1;
const FIELD_BOOLEAN: u8 = 2;

/// Selector prefixes: an item by id, a container by kind.
pub const ID_PREFIX: &str = "id:";
pub const FOLDER_PREFIX: &str = "folder:";
pub const COLLECTION_PREFIX: &str = "collection:";
/// Path mode attribute selector prefix for a custom field.
pub const FIELD_PREFIX: &str = "field:";

/// The two part Bitwarden credential: the personal API key's
/// client secret (logs in) and the account master password
/// (unlocks the end to end encrypted vault). Stored JSON
/// serialized (`{"client_secret": "...", "password": "..."}`) in a
/// secret provider's credential envelope or as either provider's
/// `token_path` file; key providers carry the parts in
/// [KeyCredential] (`token` + `password`), whose document is
/// accepted too. The parts are [SecretString]s (wiped on drop,
/// redacted by `Debug`); the JSON form exposes them only into the
/// buffer that is encrypted right after.
#[derive(Clone)]
pub struct Credential {
  pub client_secret: SecretString,
  pub password: SecretString,
}

#[derive(Deserialize)]
struct CredentialWire {
  #[serde(default, alias = "token")]
  client_secret: Option<SecretString>,
  #[serde(default)]
  password: Option<SecretString>,
}

impl Credential {
  /// Both parts, trimmed and required non-empty.
  pub fn new(
    client_secret: &str,
    password: &str,
  ) -> mogh_error::anyhow::Result<Credential> {
    let client_secret = client_secret.trim();
    if client_secret.is_empty() {
      bail!(
        "Bitwarden credential is missing the API key client secret"
      );
    }
    // Passwords are taken as given: surrounding whitespace can be
    // part of a master password.
    if password.is_empty() {
      bail!("Bitwarden credential is missing the master password");
    }
    Ok(Credential {
      client_secret: SecretString::from(client_secret.to_string()),
      password: SecretString::from(password.to_string()),
    })
  }

  /// Parse the JSON document form.
  pub fn parse(json: &str) -> mogh_error::anyhow::Result<Credential> {
    let wire: CredentialWire = serde_json::from_str(json.trim())
      .context(
        "Bitwarden credential is not a JSON document with 'client_secret' and 'password'",
      )?;
    Credential::new(
      wire
        .client_secret
        .as_ref()
        .map(|s| s.expose_secret())
        .unwrap_or_default(),
      wire
        .password
        .as_ref()
        .map(|s| s.expose_secret())
        .unwrap_or_default(),
    )
  }

  /// Parse the JSON document form from a credential source (a
  /// decrypted envelope, or the `token_path` file).
  pub async fn from_source(
    source: &ProviderCredential,
  ) -> mogh_error::anyhow::Result<Credential> {
    let document = source
      .value()
      .await
      .context("Failed to read Bitwarden credential")?;
    Credential::parse(document.expose_secret())
  }

  /// The parts of a key provider's inline credential.
  pub fn from_key_credential(
    credential: &KeyCredential,
  ) -> mogh_error::anyhow::Result<Credential> {
    Credential::new(
      credential
        .token
        .as_ref()
        .map(|s| s.expose_secret())
        .unwrap_or_default(),
      credential
        .password
        .as_ref()
        .map(|s| s.expose_secret())
        .unwrap_or_default(),
    )
  }

  /// The JSON document form, for the credential envelope. Wiped
  /// on drop; the caller encrypts it right away. The only place
  /// the parts are exposed together: serialized by reference
  /// straight into the returned buffer, no intermediate copies.
  pub fn to_json(&self) -> Zeroizing<String> {
    let bytes = serde_json::to_vec(self)
      .expect("Bitwarden credential serializes");
    Zeroizing::new(
      String::from_utf8(bytes).expect("serde_json emits UTF-8"),
    )
  }
}

impl serde::Serialize for Credential {
  fn serialize<S: serde::Serializer>(
    &self,
    serializer: S,
  ) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeStruct as _;
    let mut fields = serializer.serialize_struct("Credential", 2)?;
    fields.serialize_field(
      "client_secret",
      self.client_secret.expose_secret(),
    )?;
    fields
      .serialize_field("password", self.password.expose_secret())?;
    fields.end()
  }
}

/// Where a client's credential comes from: already in parts (a key
/// provider's decrypted inline credential), or a source holding
/// the JSON document (a secret provider's decrypted envelope, or
/// either provider's `token_path` file, read on use).
enum CredentialSource {
  Parts(Credential),
  Document(ProviderCredential),
}

impl CredentialSource {
  async fn resolve(&self) -> mogh_error::anyhow::Result<Credential> {
    match self {
      Self::Parts(credential) => Ok(credential.clone()),
      Self::Document(source) => Credential::from_source(source).await,
    }
  }
}

/// A logged in, unlocked account: the access token plus the keys
/// that decrypt the vault. Shared across clients of one provider
/// until the token nears expiry (see [Bitwarden::session]).
struct Session {
  token: SecretString,
  /// 90% of the token lifetime, so a call is never attempted
  /// with a token about to expire.
  expires_at: Instant,
  user_key: SymmetricKey,
  /// Organization keys by organization id, unwrapped at login
  /// with the account's RSA private key (which is not kept).
  /// Organizations whose key could not be unwrapped are absent:
  /// their items stay out of the vault (see
  /// [Session::decrypt_vault]).
  org_keys: HashMap<String, SymmetricKey>,
}

/// One provider's shared state: the current session `S` (replaced
/// when its token nears expiry or is rejected) and the decrypted
/// snapshot `N`, which outlives sessions — a re-login changes the
/// token, not the account keys — and is only dropped with the
/// whole slot by the module's `forget_session` (a connection /
/// credential change). Shared by the Password Manager and
/// [secrets] clients, each with its own map.
pub(super) struct Slot<S, N> {
  pub session: Option<Arc<S>>,
  pub snapshot: Arc<tokio::sync::Mutex<Option<N>>>,
}

impl<S, N> Default for Slot<S, N> {
  fn default() -> Self {
    Slot {
      session: None,
      snapshot: Default::default(),
    }
  }
}

/// A slot handed out by a provider map: locked around the login,
/// so N concurrent cache misses of one provider log in (and run
/// the key derivation) once instead of N times.
pub(super) type SharedSlot<S, N> =
  Arc<tokio::sync::Mutex<Slot<S, N>>>;

/// A logged in session: what [cached_session] and [authenticated]
/// need from it.
pub(super) trait Expiring {
  fn expires_at(&self) -> Instant;
  fn token(&self) -> &SecretString;
}

/// The provider's slot in `map` when logins are shared under
/// `key`, else the client's `own`. The read path first: after the
/// first request the slot exists, and a shard write lock per
/// request would serialize the concurrent interpolation tasks.
pub(super) fn slot_for<S, N>(
  map: &DashMap<String, SharedSlot<S, N>>,
  key: Option<&str>,
  own: &SharedSlot<S, N>,
) -> SharedSlot<S, N> {
  match key {
    Some(key) => match map.get(key) {
      Some(slot) => slot.clone(),
      None => map.entry(key.to_string()).or_default().clone(),
    },
    None => own.clone(),
  }
}

/// The slot's session: cached until 90% of the token lifetime has
/// passed, then logged in again with `login` (under the slot
/// lock, so concurrent misses log in once).
pub(super) async fn cached_session<S: Expiring, N, Fut>(
  slot: &SharedSlot<S, N>,
  login: impl FnOnce() -> Fut,
) -> mogh_error::anyhow::Result<Arc<S>>
where
  Fut: Future<Output = mogh_error::anyhow::Result<S>>,
{
  let mut slot = slot.lock().await;
  if let Some(session) = slot.session.as_ref()
    && Instant::now() < session.expires_at()
  {
    return Ok(session.clone());
  }
  let session = Arc::new(login().await?);
  slot.session = Some(session.clone());
  Ok(session)
}

/// Drop `session` from the slot if it is the one cached there (a
/// newer one, logged in meanwhile by another client, is kept).
pub(super) async fn forget_session_in<S, N>(
  slot: &SharedSlot<S, N>,
  session: &Arc<S>,
) {
  let mut slot = slot.lock().await;
  if slot
    .session
    .as_ref()
    .is_some_and(|cached| Arc::ptr_eq(cached, session))
  {
    slot.session = None;
  }
}

/// An authenticated API request through the slot's session. A
/// 401 (token revoked, or expired ahead of its lifetime) drops the
/// session and retries once with a fresh login.
pub(super) async fn authenticated<S: Expiring, N, Fut>(
  slot: &SharedSlot<S, N>,
  login: impl Fn() -> Fut,
  method: reqwest::Method,
  url: &str,
  body: Option<&serde_json::Value>,
) -> mogh_error::anyhow::Result<reqwest::Response>
where
  Fut: Future<Output = mogh_error::anyhow::Result<S>>,
{
  let client = http_client("Bitwarden")?;
  let session = cached_session(slot, &login).await?;
  let response = dispatch(
    &client,
    method.clone(),
    url,
    body,
    session.token().expose_secret(),
  )
  .await?;
  if response.status() != reqwest::StatusCode::UNAUTHORIZED {
    return Ok(response);
  }
  debug!("Bitwarden rejected the session token, logging in again");
  forget_session_in(slot, &session).await;
  let session = cached_session(slot, &login).await?;
  dispatch(
    &client,
    method,
    url,
    body,
    session.token().expose_secret(),
  )
  .await
}

/// The API and identity base URLs of a provider: `{endpoint}/api`,
/// and `auth_endpoint` (the identity override) or
/// `{endpoint}/identity`.
pub(super) fn bases(
  endpoint: Option<String>,
  auth_endpoint: Option<String>,
  what: &str,
) -> mogh_error::anyhow::Result<(String, String)> {
  let endpoint = endpoint
    .filter(|e| !e.trim().is_empty())
    .with_context(|| format!("{what} provider missing 'endpoint'"))?
    .trim()
    .trim_end_matches('/')
    .to_string();
  let identity_base =
    match auth_endpoint.filter(|a| !a.trim().is_empty()) {
      Some(auth_endpoint) => {
        auth_endpoint.trim().trim_end_matches('/').to_string()
      }
      None => format!("{endpoint}/identity"),
    };
  Ok((format!("{endpoint}/api"), identity_base))
}

/// An `id:<uuid>` selector's id, checked to be a UUID before it is
/// pasted into a URL path (a stray `/`, `?` or `#` would otherwise
/// reach another endpoint).
pub(super) fn checked_id(
  id: &str,
) -> mogh_error::anyhow::Result<String> {
  let id = id.trim();
  uuid::Uuid::parse_str(id)
    .with_context(|| format!("'{ID_PREFIX}{id}' is not a UUID"))?;
  Ok(id.to_string())
}

/// An addressable entry of the decrypted vault (an item): what
/// mappings and keys select by.
pub trait Named {
  fn id(&self) -> &str;
  fn name(&self) -> &str;
  fn revision_date(&self) -> &str;
}

/// The one entry among `entries` named exactly `name`. None when
/// there is none; an error naming their places (`place`) when
/// several. `noun` names the entries in messages.
pub(super) fn one_named<'a, T: Named>(
  entries: impl IntoIterator<Item = &'a T>,
  name: &str,
  noun: &str,
  place: impl Fn(&T) -> String,
) -> mogh_error::anyhow::Result<Option<&'a T>> {
  let mut matches =
    entries.into_iter().filter(|entry| entry.name() == name);
  let Some(first) = matches.next() else {
    return Ok(None);
  };
  let others = matches.collect::<Vec<_>>();
  if !others.is_empty() {
    let places = std::iter::once(first)
      .chain(others)
      .map(|entry| format!("{} ({})", place(entry), entry.id()))
      .collect::<Vec<_>>()
      .join(", ");
    bail!(
      "Several {noun} are named '{name}': {places}. Rename them, or select one by '{ID_PREFIX}<uuid>'"
    );
  }
  Ok(Some(first))
}

/// Path mode lookups: each name's entry among `entries`, indexed
/// once. A name several entries carry resolves as missing with a
/// warning (like a Vault name that cannot be requested): one
/// duplicate must not fail every other name of the batch.
pub(super) fn batch_named<'a, T: Named>(
  entries: &[&'a T],
  names: &[String],
  mapping_name: &str,
  noun: &str,
  place: impl Fn(&T) -> String,
) -> Vec<(String, Option<&'a T>)> {
  let mut index: HashMap<&str, Vec<&'a T>> = HashMap::new();
  for entry in entries {
    index.entry(entry.name()).or_default().push(entry);
  }
  names
    .iter()
    .map(|name| {
      let found = match index.get(name.as_str()) {
        None => None,
        Some(matches) if matches.len() == 1 => Some(matches[0]),
        Some(matches) => {
          let places = matches
            .iter()
            .map(|entry| format!("{} ({})", place(entry), entry.id()))
            .collect::<Vec<_>>()
            .join(", ");
          warn!(
            "Secret mapping '{mapping_name}' | several {noun} are named '{name}' ({places}): treated as missing, rename them"
          );
          None
        }
      };
      (name.clone(), found)
    })
    .collect()
}

/// Path mode enumeration: the entries' names, sorted, unique,
/// empty ones dropped (the contract env file exports and change
/// detection rely on).
pub fn listed_names<'a, T: Named + 'a>(
  entries: impl IntoIterator<Item = &'a T>,
) -> Vec<String> {
  let mut names = entries
    .into_iter()
    .map(|entry| entry.name().to_string())
    .filter(|name| !name.is_empty())
    .collect::<Vec<_>>();
  names.sort();
  names.dedup();
  names
}

/// Change detection: (id, revision date) per entry.
pub fn remote_states<'a, T: Named + 'a>(
  entries: impl IntoIterator<Item = &'a T>,
) -> Vec<(String, String)> {
  entries
    .into_iter()
    .map(|entry| {
      (entry.id().to_string(), entry.revision_date().to_string())
    })
    .collect()
}

struct Snapshot {
  vault: Arc<DecryptedVault>,
  /// The account revision date the snapshot was synced under.
  revision: i64,
  /// When the snapshot was last synced or confirmed unchanged.
  checked_at: Instant,
}

/// Password Manager slots by provider id.
type SessionSlot = SharedSlot<Session, Snapshot>;
static SESSIONS: LazyLock<DashMap<String, SessionSlot>> =
  LazyLock::new(Default::default);

impl Expiring for Session {
  fn expires_at(&self) -> Instant {
    self.expires_at
  }
  fn token(&self) -> &SecretString {
    &self.token
  }
}

/// The `credential_id` a Bitwarden provider needs: a personal API
/// key client id, `user.<uuid>`. Organization API keys
/// (`organization.<uuid>`) reach the management API only, never
/// vault items. 400 otherwise, at create and update.
pub fn validate_client_id(
  credential_id: Option<&str>,
) -> mogh_error::Result<()> {
  let Some(client_id) =
    credential_id.map(str::trim).filter(|id| !id.is_empty())
  else {
    return Err(
      anyhow!(
        "Bitwarden kind requires 'credential_id' (the personal API key client id, `user.<uuid>`)"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  };
  if !client_id.starts_with("user.") {
    return Err(
      anyhow!(
        "Bitwarden 'credential_id' must be a personal API key client id (`user.<uuid>`): organization API keys cannot read vault items"
      )
      .status_code(StatusCode::BAD_REQUEST),
    );
  }
  Ok(())
}

/// Drop the secret / key provider's cached session (and vault
/// snapshot) so the next call logs in afresh. Call on
/// provider-level writes (the endpoint / credential may have
/// changed) and delete.
pub fn forget_session(provider_id: &str) {
  SESSIONS.remove(provider_id);
}

/// When a session stops being reused: at 90% of the token
/// lifetime. The server's value is clamped (a week at most) so an
/// absurd `expires_in` cannot overflow the instant arithmetic.
pub(super) fn expires_at(expires_in_secs: u64) -> Instant {
  Instant::now()
    + Duration::from_secs(expires_in_secs.clamp(60, 7 * 24 * 3600))
      .mul_f64(0.9)
}

/// Client for one Bitwarden / Vaultwarden account.
pub struct Bitwarden {
  /// `{endpoint}/api`
  api_base: String,
  /// `{auth_endpoint}` or `{endpoint}/identity`
  identity_base: String,
  /// The personal API key client id (`user.<uuid>`).
  client_id: String,
  credential: CredentialSource,
  /// A stable device identifier per provider, so the server does
  /// not register (and mail about) a new device on every login.
  device_id: String,
  /// The [SESSIONS] slot this client's logins are shared through
  /// (the secret / key provider id; the prefixes keep them apart).
  /// None for clients whose credential may not be the provider's
  /// stored one (candidates at create time).
  session_cache_key: Option<String>,
  /// The session of a client that does not share: acquired once.
  own_session: SessionSlot,
}

impl Bitwarden {
  /// Logins are shared across clients of the provider (see
  /// [Bitwarden::session]); `credential` must be the provider's
  /// stored credential, or the client must be made
  /// [Bitwarden::without_session_reuse].
  pub fn from_provider(
    record: &SecretProviderRecord,
    credential: ProviderCredential,
  ) -> mogh_error::anyhow::Result<Bitwarden> {
    Bitwarden::with_credential(
      Some(record.endpoint.clone()),
      record.auth_endpoint.clone(),
      record.credential_id.clone(),
      CredentialSource::Document(credential),
      &record.id.0,
    )
  }

  /// Log in for this client alone, never through the provider's
  /// shared session: for probing a candidate credential that is
  /// not the provider's stored one.
  pub fn without_session_reuse(mut self) -> Bitwarden {
    self.session_cache_key = None;
    self
  }

  /// For Bitwarden kind key providers: the parts come from the
  /// decrypted inline credential (wrapped by a local bootstrap
  /// key), or the provider's `token_path` JSON file. Logins are
  /// shared across the provider's clients like a secret
  /// provider's: a login costs a key derivation and Bitwarden
  /// servers rate limit them, while a provider is probed, its
  /// keys created and loaded in quick succession. Provider writes
  /// call [forget_session].
  pub fn from_key_provider(
    provider: &KeyProviderRecord,
    credential: Option<KeyCredential>,
  ) -> mogh_error::anyhow::Result<Bitwarden> {
    let source = match credential {
      Some(credential) => CredentialSource::Parts(
        Credential::from_key_credential(&credential)?,
      ),
      None => CredentialSource::Document(
        crate::clients::key_provider_token(provider, None)?,
      ),
    };
    Bitwarden::with_credential(
      Some(provider.endpoint.clone()),
      provider.auth_endpoint.clone(),
      provider.credential_id.clone(),
      source,
      &provider.id.0,
    )
  }

  /// `provider_id` is the stored provider's id, sharing logins
  /// under it; empty for a candidate (create time), which logs in
  /// on its own.
  fn with_credential(
    endpoint: Option<String>,
    auth_endpoint: Option<String>,
    credential_id: Option<String>,
    credential: CredentialSource,
    provider_id: &str,
  ) -> mogh_error::anyhow::Result<Bitwarden> {
    let (api_base, identity_base) =
      bases(endpoint, auth_endpoint, "Bitwarden")?;
    let client_id = credential_id
      .filter(|id| !id.trim().is_empty())
      .context(
        "Bitwarden provider missing 'credential_id' (the API key client id, `user.<uuid>`)",
      )?
      .trim()
      .to_string();
    // Candidates (no id yet) derive the device from the account.
    let device_seed = if provider_id.is_empty() {
      format!("{api_base}|{client_id}")
    } else {
      provider_id.to_string()
    };
    Ok(Bitwarden {
      api_base,
      identity_base,
      client_id,
      credential,
      device_id: uuid::Uuid::new_v5(
        &uuid::Uuid::NAMESPACE_OID,
        device_seed.as_bytes(),
      )
      .to_string(),
      session_cache_key: (!provider_id.is_empty())
        .then(|| provider_id.to_string()),
      own_session: Default::default(),
    })
  }

  /// Verify the connection and both credential parts: log in with
  /// the API key and unlock the vault with the master password.
  /// Always a fresh login (a Test action must reach the server: a
  /// revoked key or changed master password has to show while a
  /// cached session is still young); the result replaces the
  /// cached session.
  pub async fn probe(&self) -> mogh_error::anyhow::Result<()> {
    let slot = self.session_slot();
    let mut slot = slot.lock().await;
    slot.session = Some(Arc::new(self.login().await?));
    Ok(())
  }

  /// The decrypted vault. Served from the session's snapshot while
  /// it is younger than `ttl`; past that the account revision date
  /// is checked (one small call) and the vault is only synced and
  /// decrypted again when it moved.
  pub async fn vault(
    &self,
    ttl: Duration,
  ) -> mogh_error::anyhow::Result<Arc<DecryptedVault>> {
    // The snapshot lock is held across the remote calls, so
    // concurrent callers of one provider wait for one sync rather
    // than each running their own.
    let snapshot = self.session_slot().lock().await.snapshot.clone();
    let mut snapshot = snapshot.lock().await;
    let revision = match snapshot.as_mut() {
      Some(current) if current.checked_at.elapsed() < ttl => {
        return Ok(current.vault.clone());
      }
      Some(current) => {
        let revision = self.revision_date().await?;
        if revision == current.revision {
          current.checked_at = Instant::now();
          return Ok(current.vault.clone());
        }
        Some(revision)
      }
      None => None,
    };
    // The revision is read before (or alongside) the sync: a
    // change landing in between is caught by the next check,
    // never missed.
    let (revision, sync) = match revision {
      Some(revision) => (revision, self.fetch_sync().await?),
      None => {
        tokio::try_join!(self.revision_date(), self.fetch_sync())?
      }
    };
    // Decrypting every field of every item is CPU work: off the
    // async workers, like the key derivation.
    let session = self.session().await?;
    let vault = Arc::new(
      tokio::task::spawn_blocking(move || {
        session.decrypt_vault(sync)
      })
      .await
      .context("Bitwarden vault decryption task failed")??,
    );
    *snapshot = Some(Snapshot {
      vault: vault.clone(),
      revision,
      checked_at: Instant::now(),
    });
    Ok(vault)
  }

  /// One item by id, decrypted. Errors when it does not exist or
  /// sits in the trash.
  pub async fn fetch_item(
    &self,
    id: &str,
  ) -> mogh_error::anyhow::Result<Item> {
    let id = checked_id(id)?;
    let session = self.session().await?;
    let response = self
      .send(
        reqwest::Method::GET,
        &format!("{}/ciphers/{id}", self.api_base),
        None,
      )
      .await?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
      bail!("Bitwarden holds no item with id {id}");
    }
    let response =
      ensure_success(response, "Bitwarden read item failed").await?;
    let wire: WireCipher = response
      .json()
      .await
      .context("Failed to parse Bitwarden item")?;
    session
      .decrypt_item(wire)?
      .with_context(|| format!("Bitwarden item {id} is in the trash"))
  }

  /// The item a `path` names: `id:<uuid>` fetches it, anything
  /// else is an exact item name looked up in the whole vault (None
  /// when no item has it; an error names the places when several
  /// do).
  pub async fn find_item(
    &self,
    selector: &str,
  ) -> mogh_error::anyhow::Result<Option<Item>> {
    if let Some(id) = selector.strip_prefix(ID_PREFIX) {
      return self.fetch_item(id).await.map(Some);
    }
    let vault = self.vault(Duration::ZERO).await?;
    Ok(vault.find_item_opt(selector)?.cloned())
  }

  /// Create a login item in the personal vault, its password
  /// holding `password`. Returns the item id.
  pub async fn create_login_item(
    &self,
    name: &str,
    password: &str,
    notes: &str,
  ) -> mogh_error::anyhow::Result<String> {
    let session = self.session().await?;
    let encrypt =
      |plain: &str| -> mogh_error::anyhow::Result<String> {
        Ok(
          crypto::encrypt_symmetric(
            plain.as_bytes(),
            &session.user_key,
          )?
          .to_string(),
        )
      };
    let body = json!({
      "type": ITEM_LOGIN,
      "name": encrypt(name)?,
      "notes": encrypt(notes)?,
      "favorite": false,
      "reprompt": 0,
      "folderId": null,
      "organizationId": null,
      "login": {
        "username": null,
        "password": encrypt(password)?,
        "totp": null,
        "uris": [],
      },
      "fields": [],
      "key": null,
    });
    let response = self
      .send(
        reqwest::Method::POST,
        &format!("{}/ciphers", self.api_base),
        Some(&body),
      )
      .await?;
    let response =
      ensure_success(response, "Bitwarden create item failed")
        .await?;
    let created: WireCipher = response
      .json()
      .await
      .context("Failed to parse Bitwarden created item")?;
    Ok(created.id)
  }

  /// The account revision date (epoch millis of its last change,
  /// organization items the account can see included): the cheap
  /// whole-vault change detector.
  async fn revision_date(&self) -> mogh_error::anyhow::Result<i64> {
    let response = self
      .send(
        reqwest::Method::GET,
        &format!("{}/accounts/revision-date", self.api_base),
        None,
      )
      .await?;
    let response =
      ensure_success(response, "Bitwarden revision date failed")
        .await?;
    let value: serde_json::Value = response
      .json()
      .await
      .context("Failed to parse Bitwarden revision date")?;
    match &value {
      serde_json::Value::Number(n) => {
        n.as_i64().or_else(|| n.as_f64().map(|f| f as i64))
      }
      serde_json::Value::String(s) => s.trim().parse().ok(),
      _ => None,
    }
    .with_context(|| {
      format!("Unexpected Bitwarden revision date: {value}")
    })
  }

  /// The whole vault, still encrypted.
  async fn fetch_sync(
    &self,
  ) -> mogh_error::anyhow::Result<SyncResponse> {
    let response = self
      .send(
        reqwest::Method::GET,
        &format!("{}/sync?excludeDomains=true", self.api_base),
        None,
      )
      .await?;
    let response =
      ensure_success(response, "Bitwarden sync failed").await?;
    response
      .json()
      .await
      .context("Failed to parse Bitwarden sync response")
  }

  /// The shared session slot of this client's provider, when its
  /// logins are shared; else the client's own.
  fn session_slot(&self) -> SessionSlot {
    slot_for(
      &SESSIONS,
      self.session_cache_key.as_deref(),
      &self.own_session,
    )
  }

  /// The logged in session, see [cached_session].
  async fn session(
    &self,
  ) -> mogh_error::anyhow::Result<Arc<Session>> {
    cached_session(&self.session_slot(), || self.login()).await
  }

  /// Log in with the API key and unlock the vault.
  async fn login(&self) -> mogh_error::anyhow::Result<Session> {
    let credential = self.credential.resolve().await?;
    let client = http_client("Bitwarden")?;
    let login: LoginResponse = connect_token(
      &self.identity_base,
      &[
        ("grant_type", "client_credentials"),
        ("scope", "api"),
        ("client_id", self.client_id.as_str()),
        ("client_secret", credential.client_secret.expose_secret()),
        // The field names Bitwarden's own identity server expects
        // (Vaultwarden accepts them too).
        ("deviceType", DEVICE_TYPE),
        ("deviceIdentifier", self.device_id.as_str()),
        ("deviceName", DEVICE_NAME),
      ],
    )
    .await?;
    let token = login.access_token;

    // The profile carries the email (the KDF salt, when the login
    // response does not spell it out) and the organization keys.
    let response = dispatch(
      &client,
      reqwest::Method::GET,
      &format!("{}/accounts/profile", self.api_base),
      None,
      token.expose_secret(),
    )
    .await?;
    let response =
      ensure_success(response, "Bitwarden profile fetch failed")
        .await?;
    let profile: Profile = response
      .json()
      .await
      .context("Failed to parse Bitwarden account profile")?;

    let unlock = login
      .user_decryption_options
      .and_then(|options| options.master_password_unlock);
    let kdf = match &unlock {
      Some(unlock) => Kdf::from_wire(
        unlock.kdf.kdf_type,
        unlock.kdf.iterations,
        unlock.kdf.memory,
        unlock.kdf.parallelism,
      ),
      None => Kdf::from_wire(
        login.kdf.context(
          "Bitwarden login response carries no KDF settings",
        )?,
        login.kdf_iterations,
        login.kdf_memory,
        login.kdf_parallelism,
      ),
    }?;
    let email = unlock
      .as_ref()
      .and_then(|unlock| unlock.salt.clone())
      .or(profile.email)
      .context("Bitwarden account has no email (needed as the key derivation salt)")?;
    let wrapped_user_key = login
      .key
      .or_else(|| {
        unlock
          .as_ref()
          .and_then(|unlock| unlock.master_key_encrypted_user_key.clone())
      })
      .or(profile.key)
      .context(
        "Bitwarden login response carries no master password wrapped user key (accounts without a master password are not supported)",
      )?;
    // The derivation is deliberately slow (hundreds of ms of
    // PBKDF2, or memory-hard Argon2id): off the async workers.
    let master_key = {
      let password = Zeroizing::new(
        credential.password.expose_secret().to_string(),
      );
      let email = email.clone();
      let kdf = kdf.clone();
      tokio::task::spawn_blocking(move || {
        crypto::derive_master_key(&password, &email, &kdf)
      })
      .await
      .context("Bitwarden key derivation task failed")??
    };
    let user_key = crypto::decrypt_user_key(
      &master_key,
      &wrapped_user_key
        .parse::<EncString>()
        .context("Bitwarden user key")?,
    )
    .context(
      "Failed to unlock the Bitwarden vault (wrong master password?)",
    )?;
    drop(master_key);

    let private_key = login
      .private_key
      .or(profile.private_key)
      .filter(|key| !key.is_empty())
      .map(|wrapped| -> mogh_error::anyhow::Result<PrivateKey> {
        let der = crypto::decrypt_symmetric(
          &wrapped
            .parse::<EncString>()
            .context("Bitwarden private key")?,
          &user_key,
        )?;
        PrivateKey::from_der(&der)
      })
      .transpose()
      .context("Failed to unwrap the Bitwarden RSA private key")?;
    let mut org_keys = HashMap::new();
    for organization in profile.organizations {
      // Memberships not yet confirmed carry no key.
      let Some(wrapped) = organization.key.filter(|k| !k.is_empty())
      else {
        continue;
      };
      let name =
        organization.name.unwrap_or_else(|| organization.id.clone());
      let unwrapped = private_key
        .as_ref()
        .context("the account has no RSA private key to unwrap it")
        .and_then(|private_key| {
          private_key.decapsulate(&wrapped.parse::<EncString>()?)
        });
      match unwrapped {
        Ok(key) => {
          org_keys.insert(organization.id, key);
        }
        // One organization the account cannot decrypt (eg. one
        // moved to v2 encryption) must not take the personal
        // vault and the other organizations down with it: its
        // items stay out of the vault, and a mapping into it
        // resolves nothing (with the warning to explain why).
        Err(e) => warn!(
          "Bitwarden account {} | organization '{name}' ({}) key cannot be unwrapped, its items are unavailable | {e:#}",
          self.client_id, organization.id
        ),
      }
    }
    Ok(Session {
      token,
      expires_at: expires_at(login.expires_in),
      user_key,
      org_keys,
    })
  }

  /// An authenticated API request, see [authenticated].
  async fn send(
    &self,
    method: reqwest::Method,
    url: &str,
    body: Option<&serde_json::Value>,
  ) -> mogh_error::anyhow::Result<reqwest::Response> {
    authenticated(
      &self.session_slot(),
      || self.login(),
      method,
      url,
      body,
    )
    .await
  }
}

/// The `client_credentials` login: `POST {identity}/connect/token`
/// with the form, the response parsed as `R`.
pub(super) async fn connect_token<R: DeserializeOwned>(
  identity_base: &str,
  form: &[(&str, &str)],
) -> mogh_error::anyhow::Result<R> {
  let response = http_client("Bitwarden")?
    .post(format!("{identity_base}/connect/token"))
    .header(reqwest::header::USER_AGENT, USER_AGENT)
    .header(reqwest::header::ACCEPT, "application/json")
    .form(form)
    .send()
    .await
    .context("Failed to reach Bitwarden identity endpoint")?;
  let response =
    ensure_success(response, "Bitwarden login failed").await?;
  response
    .json()
    .await
    .context("Failed to parse Bitwarden login response")
}

/// An authenticated API request (bearer token, JSON body when
/// given), shared by both clients.
pub(super) async fn dispatch(
  client: &reqwest::Client,
  method: reqwest::Method,
  url: &str,
  body: Option<&serde_json::Value>,
  token: &str,
) -> mogh_error::anyhow::Result<reqwest::Response> {
  let mut request = client
    .request(method, url)
    .bearer_auth(token)
    .header(reqwest::header::USER_AGENT, USER_AGENT)
    .header(reqwest::header::ACCEPT, "application/json");
  if let Some(body) = body {
    request = request.json(body);
  }
  request
    .send()
    .await
    .context("Failed to reach Bitwarden API endpoint")
}

impl Session {
  /// The key wrapping an item's fields (or its item key): the
  /// organization key for organization items, else the user key.
  fn owner_key(
    &self,
    organization_id: Option<&str>,
  ) -> mogh_error::anyhow::Result<&SymmetricKey> {
    match organization_id {
      None => Ok(&self.user_key),
      Some(id) => self.org_keys.get(id).with_context(|| {
        format!(
          "No key for organization {id} (membership not confirmed?)"
        )
      }),
    }
  }

  /// Decrypt one item. None for items in the trash. Any field
  /// that fails to decrypt fails the item (naming it): a partially
  /// readable vault, eg. after a migration to v2 encryption, must
  /// surface rather than silently drop entries.
  fn decrypt_item(
    &self,
    wire: WireCipher,
  ) -> mogh_error::anyhow::Result<Option<Item>> {
    if wire.deleted_date.is_some() {
      return Ok(None);
    }
    let id = wire.id.clone();
    self.decrypt_item_inner(wire).with_context(|| {
      format!("Failed to decrypt Bitwarden item {id}")
    })
  }

  fn decrypt_item_inner(
    &self,
    wire: WireCipher,
  ) -> mogh_error::anyhow::Result<Option<Item>> {
    let owner = self.owner_key(wire.organization_id.as_deref())?;
    // Items saved by 2023.9+ clients carry their own key, wrapped
    // by the owner key; older items are encrypted by it directly.
    let item_key = match wire.key.as_deref().filter(|k| !k.is_empty())
    {
      Some(wrapped) => Some(crypto::symmetric_key_from(
        &crypto::decrypt_symmetric(
          &wrapped.parse::<EncString>().context("item key")?,
          owner,
        )
        .context("item key")?,
      )?),
      None => None,
    };
    let key = item_key.as_ref().unwrap_or(owner);
    let decrypt = |value: Option<String>,
                   what: &str|
     -> mogh_error::anyhow::Result<
      Option<Zeroizing<String>>,
    > {
      match value {
        Some(value) if !value.is_empty() => {
          let enc = value
            .parse::<EncString>()
            .with_context(|| what.to_string())?;
          crypto::decrypt_symmetric_string(&enc, key)
            .with_context(|| what.to_string())
            .map(Some)
        }
        _ => Ok(None),
      }
    };
    let name = decrypt(wire.name, "name")?
      .map(|name| name.to_string())
      .unwrap_or_default();
    let notes = decrypt(wire.notes, "notes")?;
    let (username, password, totp, uris) = match wire.login {
      Some(login) => (
        decrypt(login.username, "login.username")?,
        decrypt(login.password, "login.password")?,
        decrypt(login.totp, "login.totp")?,
        login
          .uris
          .unwrap_or_default()
          .into_iter()
          .filter_map(|uri| decrypt(uri.uri, "login.uri").transpose())
          .collect::<Result<Vec<_>, _>>()?,
      ),
      None => (None, None, None, Vec::new()),
    };
    let fields = wire
      .fields
      .unwrap_or_default()
      .into_iter()
      .map(|field| -> mogh_error::anyhow::Result<Field> {
        Ok(Field {
          name: decrypt(field.name, "field name")?
            .map(|name| name.to_string())
            .unwrap_or_default(),
          value: decrypt(field.value, "field value")?,
          kind: field.kind.unwrap_or(FIELD_TEXT),
        })
      })
      .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(Item {
      id: wire.id,
      kind: wire.kind,
      name,
      folder_id: wire.folder_id.filter(|id| !id.is_empty()),
      organization_id: wire
        .organization_id
        .filter(|id| !id.is_empty()),
      collection_ids: wire.collection_ids.unwrap_or_default(),
      username,
      password,
      totp,
      notes,
      uris,
      fields,
      revision_date: wire.revision_date.unwrap_or_default(),
    }))
  }

  fn decrypt_vault(
    &self,
    sync: SyncResponse,
  ) -> mogh_error::anyhow::Result<DecryptedVault> {
    let organizations = sync
      .profile
      .map(|profile| {
        profile
          .organizations
          .into_iter()
          .map(|org| (org.id.clone(), org.name.unwrap_or(org.id)))
          .collect::<HashMap<_, _>>()
      })
      .unwrap_or_default();
    let mut folders = HashMap::new();
    for folder in sync.folders {
      let name = match folder.name.filter(|n| !n.is_empty()) {
        Some(name) => crypto::decrypt_symmetric_string(
          &name.parse::<EncString>()?,
          &self.user_key,
        )
        .with_context(|| {
          format!("Failed to decrypt Bitwarden folder {}", folder.id)
        })?
        .to_string(),
        None => String::new(),
      };
      folders.insert(folder.id, name);
    }
    // Organizations whose key did not unwrap at login: their
    // collections and items are left out, named once.
    let mut unavailable = std::collections::HashSet::new();
    let mut collections = HashMap::new();
    for collection in sync.collections {
      let organization_id =
        collection.organization_id.unwrap_or_default();
      let Some(key) = self.org_keys.get(&organization_id) else {
        unavailable.insert(organization_id);
        continue;
      };
      let name = match collection.name.filter(|n| !n.is_empty()) {
        Some(name) => crypto::decrypt_symmetric_string(
          &name.parse::<EncString>()?,
          key,
        )
        .with_context(|| {
          format!(
            "Failed to decrypt Bitwarden collection {}",
            collection.id
          )
        })?
        .to_string(),
        None => String::new(),
      };
      collections.insert(
        collection.id,
        Collection {
          organization_id,
          name,
        },
      );
    }
    let mut items = Vec::with_capacity(sync.ciphers.len());
    for cipher in sync.ciphers {
      if let Some(organization_id) = cipher
        .organization_id
        .as_deref()
        .filter(|id| !id.is_empty())
        && !self.org_keys.contains_key(organization_id)
      {
        unavailable.insert(organization_id.to_string());
        continue;
      }
      if let Some(item) = self.decrypt_item(cipher)? {
        items.push(item);
      }
    }
    for organization_id in unavailable {
      warn!(
        "Bitwarden organization '{}' ({organization_id}) has no usable key: its collections and items are left out of the vault",
        organizations
          .get(&organization_id)
          .cloned()
          .unwrap_or_default()
      );
    }
    Ok(DecryptedVault {
      items,
      folders,
      collections,
      organizations,
    })
  }
}

/// The decrypted vault: every item outside the trash, with the
/// folders / collections / organizations that scope them.
pub struct DecryptedVault {
  pub items: Vec<Item>,
  /// Folder id -> name.
  pub folders: HashMap<String, String>,
  /// Collection id -> organization + full name (nested collections
  /// carry their nesting in the name, `Team/Prod`).
  pub collections: HashMap<String, Collection>,
  /// Organization id -> name.
  pub organizations: HashMap<String, String>,
}

pub struct Collection {
  pub organization_id: String,
  pub name: String,
}

/// One decrypted vault item. Values are wiped when dropped (and
/// left out of `Debug`); the name and ids are the addressing
/// scheme mappings refer to.
#[derive(Clone)]
pub struct Item {
  pub id: String,
  /// The item type: 1 login, 2 secure note, 3 card, 4 identity,
  /// 5 SSH key.
  pub kind: u8,
  pub name: String,
  pub folder_id: Option<String>,
  pub organization_id: Option<String>,
  pub collection_ids: Vec<String>,
  pub username: Option<Zeroizing<String>>,
  pub password: Option<Zeroizing<String>>,
  /// The TOTP seed / `otpauth://` URI as stored (no code is
  /// generated).
  pub totp: Option<Zeroizing<String>>,
  pub notes: Option<Zeroizing<String>>,
  pub uris: Vec<Zeroizing<String>>,
  pub fields: Vec<Field>,
  /// The item's last change, as the server formats it.
  pub revision_date: String,
}

impl Named for Item {
  fn id(&self) -> &str {
    &self.id
  }
  fn name(&self) -> &str {
    &self.name
  }
  fn revision_date(&self) -> &str {
    &self.revision_date
  }
}

impl std::fmt::Debug for Item {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("Item")
      .field("id", &self.id)
      .field("kind", &self.kind)
      .field("name", &self.name)
      .field("folder_id", &self.folder_id)
      .field("organization_id", &self.organization_id)
      .field("collection_ids", &self.collection_ids)
      .field("fields", &self.fields.len())
      .field("revision_date", &self.revision_date)
      .finish_non_exhaustive()
  }
}

#[derive(Clone)]
pub struct Field {
  pub name: String,
  pub value: Option<Zeroizing<String>>,
  /// 0 text, 1 hidden, 2 boolean, 3 linked.
  pub kind: u8,
}

/// Which attribute of an item a Path mode mapping serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attribute {
  Password,
  Username,
  Totp,
  Notes,
  /// The first URI.
  Uri,
  /// A custom field by exact name.
  Field(String),
}

impl Attribute {
  /// Parse a mapping's `field`: `password` (default when unset /
  /// empty), `username`, `totp`, `notes`, `uri`, or
  /// `field:<custom field name>`.
  pub fn parse(
    field: Option<&str>,
  ) -> mogh_error::anyhow::Result<Attribute> {
    let field = field.unwrap_or_default().trim();
    if let Some(name) = field.strip_prefix(FIELD_PREFIX) {
      let name = name.trim();
      if name.is_empty() {
        bail!(
          "Bitwarden attribute '{FIELD_PREFIX}' needs a custom field name"
        );
      }
      return Ok(Attribute::Field(name.to_string()));
    }
    Ok(match field {
      "" | "password" => Attribute::Password,
      "username" => Attribute::Username,
      "totp" => Attribute::Totp,
      "notes" => Attribute::Notes,
      "uri" => Attribute::Uri,
      other => bail!(
        "Unknown Bitwarden item attribute '{other}' (expected password, username, totp, notes, uri or field:<name>)"
      ),
    })
  }
}

/// Where a Map mode mapping reads its map from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MapSource {
  /// The item's custom fields, name -> value.
  Fields,
  /// The item's notes, a JSON object or `KEY=VALUE` lines.
  Notes,
}

impl MapSource {
  /// Parse a mapping's `field`: `fields` (default when unset /
  /// empty) or `notes`.
  pub fn parse(
    field: Option<&str>,
  ) -> mogh_error::anyhow::Result<MapSource> {
    Ok(match field.unwrap_or_default().trim() {
      "" | "fields" => MapSource::Fields,
      "notes" => MapSource::Notes,
      other => bail!(
        "Unknown Bitwarden map source '{other}' (expected fields or notes)"
      ),
    })
  }
}

impl Item {
  pub fn attribute(
    &self,
    attribute: &Attribute,
  ) -> Option<Zeroizing<String>> {
    match attribute {
      Attribute::Password => self.password.clone(),
      Attribute::Username => self.username.clone(),
      Attribute::Totp => self.totp.clone(),
      Attribute::Notes => self.notes.clone(),
      Attribute::Uri => self.uris.first().cloned(),
      Attribute::Field(name) => self
        .fields
        .iter()
        .find(|field| field.name == *name && field.is_value())
        .and_then(|field| field.value.clone()),
    }
  }

  /// The custom fields as a name -> value map (text, hidden and
  /// boolean fields; linked fields hold no value of their own).
  pub fn fields_map(&self) -> HashMap<String, Zeroizing<String>> {
    self
      .fields
      .iter()
      .filter(|field| field.is_value() && !field.name.is_empty())
      .filter_map(|field| {
        field.value.clone().map(|value| (field.name.clone(), value))
      })
      .collect()
  }

  /// Where a Bitwarden kind encryption key's material sits: a
  /// login item's password, or a secure note's notes.
  pub fn key_material(&self) -> Option<&Zeroizing<String>> {
    match self.kind {
      ITEM_LOGIN => self.password.as_ref(),
      ITEM_SECURE_NOTE => self.notes.as_ref(),
      _ => None,
    }
  }

  /// [Self::key_material], or the one error naming the item and
  /// what it should be (shared by key creation and loading).
  pub fn key_material_or_err(
    &self,
  ) -> mogh_error::anyhow::Result<&Zeroizing<String>> {
    self.key_material().with_context(|| {
      format!(
        "Bitwarden item '{}' holds no key: use a login item (password) or a secure note (notes)",
        self.name
      )
    })
  }
}

impl Field {
  fn is_value(&self) -> bool {
    matches!(self.kind, FIELD_TEXT | FIELD_HIDDEN | FIELD_BOOLEAN)
  }
}

/// A Path mode mapping's `path`: the container names are looked
/// up in.
enum Container<'a> {
  /// Empty path: the whole vault.
  Whole,
  Folder(&'a str),
  Collection(&'a str),
  /// A bare name: a folder or a collection, whichever exists.
  Either(&'a str),
}

fn parse_container(path: &str) -> Container<'_> {
  let path = path.trim();
  if path.is_empty() {
    Container::Whole
  } else if let Some(name) = path.strip_prefix(FOLDER_PREFIX) {
    Container::Folder(name.trim())
  } else if let Some(name) = path.strip_prefix(COLLECTION_PREFIX) {
    Container::Collection(name.trim())
  } else {
    Container::Either(path)
  }
}

/// The folders and collections a Path mode `path` selects.
enum Selected<'a> {
  Whole,
  Ids {
    folders: Vec<&'a String>,
    collections: Vec<&'a String>,
  },
}

impl DecryptedVault {
  /// Resolve the container `path` names (see [parse_container]).
  /// None when no folder or collection has the name. A bare name
  /// matching both a folder and a collection is ambiguous: an
  /// error asks for the prefix.
  fn select_container(
    &self,
    path: &str,
  ) -> mogh_error::anyhow::Result<Option<Selected<'_>>> {
    let (folders, collections) = match parse_container(path) {
      Container::Whole => return Ok(Some(Selected::Whole)),
      Container::Folder(name) => (self.folder_ids(name), Vec::new()),
      Container::Collection(name) => {
        (Vec::new(), self.collection_ids(name))
      }
      Container::Either(name) => {
        let (folders, collections) =
          (self.folder_ids(name), self.collection_ids(name));
        if !folders.is_empty() && !collections.is_empty() {
          bail!(
            "'{name}' names both a folder and a collection: use '{FOLDER_PREFIX}{name}' or '{COLLECTION_PREFIX}{name}'"
          );
        }
        (folders, collections)
      }
    };
    if folders.is_empty() && collections.is_empty() {
      return Ok(None);
    }
    Ok(Some(Selected::Ids {
      folders,
      collections,
    }))
  }

  fn items_in(&self, selected: Selected<'_>) -> Vec<&Item> {
    match selected {
      Selected::Whole => self.items.iter().collect(),
      Selected::Ids {
        folders,
        collections,
      } => self
        .items
        .iter()
        .filter(|item| {
          item
            .folder_id
            .as_ref()
            .is_some_and(|id| folders.contains(&id))
            || item
              .collection_ids
              .iter()
              .any(|id| collections.contains(&id))
        })
        .collect(),
    }
  }

  /// The items inside the container `path` names: an error when
  /// no folder or collection has the name (for mapping creation
  /// and tests, where a typo must surface).
  pub fn container_items(
    &self,
    path: &str,
  ) -> mogh_error::anyhow::Result<Vec<&Item>> {
    let selected =
      self.select_container(path)?.with_context(|| {
        format!(
          "Bitwarden holds no folder or collection named '{}'",
          path.trim()
        )
      })?;
    Ok(self.items_in(selected))
  }

  /// [DecryptedVault::container_items] for resolution: a folder or
  /// collection that no longer exists holds no items (its names
  /// resolve as missing, like a Vault KV path that is gone) rather
  /// than failing every other secret of the environment. One
  /// warning per lookup. Ambiguity stays an error.
  pub fn container_items_lenient(
    &self,
    path: &str,
    mapping_name: &str,
  ) -> mogh_error::anyhow::Result<Vec<&Item>> {
    match self.select_container(path)? {
      Some(selected) => Ok(self.items_in(selected)),
      None => {
        warn!(
          "Secret mapping '{mapping_name}' | Bitwarden holds no folder or collection named '{}': its names resolve as missing",
          path.trim()
        );
        Ok(Vec::new())
      }
    }
  }

  fn folder_ids(&self, name: &str) -> Vec<&String> {
    self
      .folders
      .iter()
      .filter(|(_, folder)| *folder == name)
      .map(|(id, _)| id)
      .collect()
  }

  fn collection_ids(&self, name: &str) -> Vec<&String> {
    self
      .collections
      .iter()
      .filter(|(_, collection)| collection.name == name)
      .map(|(id, _)| id)
      .collect()
  }

  /// The item `selector` names: `id:<uuid>`, or an exact name in
  /// the whole vault. Errors when several items carry the name.
  pub fn find_item_opt(
    &self,
    selector: &str,
  ) -> mogh_error::anyhow::Result<Option<&Item>> {
    let selector = selector.trim();
    if let Some(id) = selector.strip_prefix(ID_PREFIX) {
      return Ok(self.items.iter().find(|item| item.id == id.trim()));
    }
    self.item_named(self.items.iter(), selector)
  }

  /// Like [DecryptedVault::find_item_opt], erroring when missing.
  pub fn find_item(
    &self,
    selector: &str,
  ) -> mogh_error::anyhow::Result<&Item> {
    self.find_item_opt(selector)?.with_context(|| {
      format!("Bitwarden holds no item named '{}'", selector.trim())
    })
  }

  /// The one item among `items` with exactly `name`. None when
  /// there is none; an error naming their places when several.
  pub fn item_named<'a>(
    &'a self,
    items: impl IntoIterator<Item = &'a Item>,
    name: &str,
  ) -> mogh_error::anyhow::Result<Option<&'a Item>> {
    one_named(items, name, "Bitwarden items", |item| {
      self.place_of(item)
    })
  }

  /// Path mode lookups, see [batch_named].
  pub fn items_named<'a>(
    &'a self,
    items: &[&'a Item],
    names: &[String],
    mapping_name: &str,
  ) -> Vec<(String, Option<&'a Item>)> {
    batch_named(
      items,
      names,
      mapping_name,
      "Bitwarden items",
      |item| self.place_of(item),
    )
  }

  /// Where an item sits, for messages.
  fn place_of(&self, item: &Item) -> String {
    if let Some(collection) = item
      .collection_ids
      .iter()
      .find_map(|id| self.collections.get(id))
    {
      let organization = self
        .organizations
        .get(&collection.organization_id)
        .cloned()
        .unwrap_or_else(|| collection.organization_id.clone());
      return format!(
        "collection '{}' of organization '{organization}'",
        collection.name
      );
    }
    if let Some(organization_id) = &item.organization_id {
      let organization = self
        .organizations
        .get(organization_id)
        .cloned()
        .unwrap_or_else(|| organization_id.clone());
      return format!("organization '{organization}'");
    }
    match item.folder_id.as_ref().and_then(|id| self.folders.get(id))
    {
      Some(folder) => format!("folder '{folder}'"),
      None => String::from("personal vault"),
    }
  }
}

// Wire types

#[derive(Deserialize)]
struct LoginResponse {
  access_token: SecretString,
  #[serde(default = "default_expires_in")]
  expires_in: u64,
  #[serde(rename = "Key", alias = "key")]
  key: Option<String>,
  #[serde(rename = "PrivateKey", alias = "privateKey")]
  private_key: Option<String>,
  #[serde(rename = "Kdf", alias = "kdf")]
  kdf: Option<i32>,
  #[serde(rename = "KdfIterations", alias = "kdfIterations")]
  kdf_iterations: Option<u32>,
  #[serde(rename = "KdfMemory", alias = "kdfMemory")]
  kdf_memory: Option<u32>,
  #[serde(rename = "KdfParallelism", alias = "kdfParallelism")]
  kdf_parallelism: Option<u32>,
  #[serde(
    rename = "UserDecryptionOptions",
    alias = "userDecryptionOptions"
  )]
  user_decryption_options: Option<UserDecryptionOptions>,
}

fn default_expires_in() -> u64 {
  3600
}

#[derive(Deserialize)]
struct UserDecryptionOptions {
  #[serde(
    rename = "MasterPasswordUnlock",
    alias = "masterPasswordUnlock"
  )]
  master_password_unlock: Option<MasterPasswordUnlock>,
}

#[derive(Deserialize)]
struct MasterPasswordUnlock {
  #[serde(rename = "Kdf", alias = "kdf")]
  kdf: KdfSettings,
  #[serde(
    rename = "MasterKeyEncryptedUserKey",
    alias = "masterKeyEncryptedUserKey"
  )]
  master_key_encrypted_user_key: Option<String>,
  #[serde(rename = "Salt", alias = "salt")]
  salt: Option<String>,
}

#[derive(Deserialize)]
struct KdfSettings {
  #[serde(rename = "KdfType", alias = "kdfType")]
  kdf_type: i32,
  #[serde(rename = "Iterations", alias = "iterations")]
  iterations: Option<u32>,
  #[serde(rename = "Memory", alias = "memory")]
  memory: Option<u32>,
  #[serde(rename = "Parallelism", alias = "parallelism")]
  parallelism: Option<u32>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Profile {
  email: Option<String>,
  key: Option<String>,
  private_key: Option<String>,
  #[serde(default)]
  organizations: Vec<ProfileOrganization>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ProfileOrganization {
  id: String,
  name: Option<String>,
  key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncResponse {
  profile: Option<Profile>,
  #[serde(default)]
  folders: Vec<WireFolder>,
  #[serde(default)]
  collections: Vec<WireCollection>,
  #[serde(default)]
  ciphers: Vec<WireCipher>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireFolder {
  id: String,
  name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCollection {
  id: String,
  organization_id: Option<String>,
  name: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireCipher {
  id: String,
  #[serde(rename = "type")]
  kind: u8,
  name: Option<String>,
  notes: Option<String>,
  login: Option<WireLogin>,
  fields: Option<Vec<WireField>>,
  folder_id: Option<String>,
  organization_id: Option<String>,
  collection_ids: Option<Vec<String>>,
  revision_date: Option<String>,
  deleted_date: Option<String>,
  key: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireLogin {
  username: Option<String>,
  password: Option<String>,
  totp: Option<String>,
  uris: Option<Vec<WireUri>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireUri {
  uri: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct WireField {
  name: Option<String>,
  value: Option<String>,
  #[serde(rename = "type")]
  kind: Option<u8>,
}

#[cfg(test)]
mod tests {
  use super::*;

  fn item(
    id: &str,
    name: &str,
    folder: Option<&str>,
    collections: &[&str],
  ) -> Item {
    Item {
      id: id.to_string(),
      kind: ITEM_LOGIN,
      name: name.to_string(),
      folder_id: folder.map(str::to_string),
      organization_id: (!collections.is_empty())
        .then(|| "org".to_string()),
      collection_ids: collections
        .iter()
        .map(|c| c.to_string())
        .collect(),
      username: Some(Zeroizing::new(String::from("user"))),
      password: Some(Zeroizing::new(format!("{name}-password"))),
      totp: None,
      notes: Some(Zeroizing::new(String::from("A=1\nB=2"))),
      uris: vec![Zeroizing::new(String::from("https://example.com"))],
      fields: vec![
        Field {
          name: "api".into(),
          value: Some(Zeroizing::new("k".into())),
          kind: FIELD_HIDDEN,
        },
        Field {
          name: "flag".into(),
          value: Some(Zeroizing::new("true".into())),
          kind: FIELD_BOOLEAN,
        },
        Field {
          name: "linked".into(),
          value: None,
          kind: 3,
        },
      ],
      revision_date: "2026-09-10T00:00:00Z".into(),
    }
  }

  fn vault() -> DecryptedVault {
    DecryptedVault {
      items: vec![
        item("i1", "DB_PASSWORD", Some("f1"), &[]),
        item("i2", "DB_PASSWORD", None, &["c1"]),
        item("i3", "API_KEY", Some("f1"), &[]),
        item("i4", "loose", None, &[]),
      ],
      folders: HashMap::from([
        ("f1".to_string(), "cicada".to_string()),
        ("f2".to_string(), "shared".to_string()),
      ]),
      collections: HashMap::from([(
        "c1".to_string(),
        Collection {
          organization_id: "org".into(),
          name: "shared".into(),
        },
      )]),
      organizations: HashMap::from([(
        "org".to_string(),
        "Acme".to_string(),
      )]),
    }
  }

  #[test]
  fn containers_resolve_by_kind_and_refuse_ambiguity() {
    let vault = vault();
    let whole = vault.container_items("").unwrap();
    assert_eq!(whole.len(), 4);
    let folder = vault.container_items("cicada").unwrap();
    assert_eq!(
      folder.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
      ["i1", "i3"]
    );
    let collection =
      vault.container_items("collection:shared").unwrap();
    assert_eq!(collection.len(), 1);
    assert_eq!(collection[0].id, "i2");
    // `shared` is both a folder and a collection.
    let e = vault.container_items("shared").unwrap_err().to_string();
    assert!(e.contains("folder:shared"), "{e}");
    assert!(
      vault.container_items("folder:shared").unwrap().is_empty()
    );
    let e = vault.container_items("nope").unwrap_err().to_string();
    assert!(
      e.contains("no folder or collection named 'nope'"),
      "{e}"
    );
    // Resolution tolerates a vanished container, not an ambiguous
    // one.
    assert!(
      vault
        .container_items_lenient("nope", "m")
        .unwrap()
        .is_empty()
    );
    assert_eq!(
      vault.container_items_lenient("cicada", "m").unwrap().len(),
      2
    );
    assert!(vault.container_items_lenient("shared", "m").is_err());
  }

  #[test]
  fn item_lookup_is_exact_and_names_duplicates() {
    let vault = vault();
    assert_eq!(vault.find_item("API_KEY").unwrap().id, "i3");
    assert_eq!(vault.find_item("id:i4").unwrap().id, "i4");
    assert!(vault.find_item_opt("api_key").unwrap().is_none());
    let e = vault.find_item("DB_PASSWORD").unwrap_err().to_string();
    assert!(e.contains("folder 'cicada' (i1)"), "{e}");
    assert!(
      e.contains("collection 'shared' of organization 'Acme' (i2)"),
      "{e}"
    );
    // Scoped to the folder, the name is unique again.
    let items = vault.container_items("cicada").unwrap();
    assert_eq!(
      vault
        .item_named(items.iter().copied(), "DB_PASSWORD")
        .unwrap()
        .unwrap()
        .id,
      "i1"
    );
    // Batch lookups: a duplicate is missing, the rest resolve.
    let all = vault.container_items("").unwrap();
    let names = ["DB_PASSWORD", "API_KEY", "nope"]
      .map(String::from)
      .to_vec();
    let found = vault.items_named(&all, &names, "m");
    assert!(
      found[0].1.is_none(),
      "ambiguous names resolve as missing"
    );
    assert_eq!(found[1].1.unwrap().id, "i3");
    assert!(found[2].1.is_none());
  }

  #[test]
  fn attributes_and_map_sources_parse() {
    assert_eq!(Attribute::parse(None).unwrap(), Attribute::Password);
    assert_eq!(
      Attribute::parse(Some(" ")).unwrap(),
      Attribute::Password
    );
    assert_eq!(
      Attribute::parse(Some("uri")).unwrap(),
      Attribute::Uri
    );
    assert_eq!(
      Attribute::parse(Some("field: api ")).unwrap(),
      Attribute::Field("api".into())
    );
    assert!(Attribute::parse(Some("field:")).is_err());
    assert!(Attribute::parse(Some("value")).is_err());
    assert_eq!(MapSource::parse(None).unwrap(), MapSource::Fields);
    assert_eq!(
      MapSource::parse(Some("notes")).unwrap(),
      MapSource::Notes
    );
    assert!(MapSource::parse(Some("password")).is_err());
  }

  #[test]
  fn item_values_follow_the_attribute() {
    let item = item("i", "X", None, &[]);
    assert_eq!(
      *item.attribute(&Attribute::Password).unwrap(),
      "X-password"
    );
    assert_eq!(
      *item.attribute(&Attribute::Uri).unwrap(),
      "https://example.com"
    );
    assert_eq!(
      *item.attribute(&Attribute::Field("api".into())).unwrap(),
      "k"
    );
    assert!(
      item.attribute(&Attribute::Field("linked".into())).is_none()
    );
    assert!(item.attribute(&Attribute::Totp).is_none());
    let map = item.fields_map();
    assert_eq!(map.len(), 2, "linked fields carry no value");
    assert_eq!(*map["flag"], "true");
    assert_eq!(**item.key_material().unwrap(), "X-password");
    let mut note = item.clone();
    note.kind = ITEM_SECURE_NOTE;
    assert_eq!(**note.key_material().unwrap(), "A=1\nB=2");
    note.kind = 3;
    assert!(note.key_material().is_none());
  }

  #[test]
  fn credentials_round_trip_through_json() {
    let credential =
      Credential::new(" secret ", " p a s s ").unwrap();
    let json = credential.to_json();
    assert_eq!(
      json.as_str(),
      r#"{"client_secret":"secret","password":" p a s s "}"#
    );
    let parsed = Credential::parse(&json).unwrap();
    assert_eq!(parsed.client_secret.expose_secret(), "secret");
    assert_eq!(parsed.password.expose_secret(), " p a s s ");
    assert!(Credential::parse(r#"{"client_secret":"x"}"#).is_err());
    assert!(Credential::parse("not json").is_err());
    assert!(Credential::new("", "p").is_err());
    let key_credential = KeyCredential {
      token: Some(SecretString::from("tok")),
      certificate: None,
      password: Some(SecretString::from("pw")),
    };
    let from_key =
      Credential::from_key_credential(&key_credential).unwrap();
    assert_eq!(from_key.client_secret.expose_secret(), "tok");
    key_credential_without_password_fails();
  }

  fn key_credential_without_password_fails() {
    let key_credential = KeyCredential {
      token: Some(SecretString::from("tok")),
      certificate: None,
      password: None,
    };
    assert!(
      Credential::from_key_credential(&key_credential).is_err()
    );
  }

  #[test]
  fn endpoints_and_device_ids_are_derived() {
    let record = SecretProviderRecord {
      id: cicada_client::entities::secret_provider::SecretProviderId(
        String::from("secprov_1"),
      ),
      name: "bw".into(),
      kind: cicada_client::entities::secret_provider::SecretProviderKind::Bitwarden,
      endpoint: "https://vw.example.com/".into(),
      auth_endpoint: None,
      credential_id: Some("user.abc".into()),
      credential_set: true,
      encryption_key: None,
      token_path: None,
      cache_ttl_secs: 120,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    let client = Bitwarden::from_provider(
      &record,
      ProviderCredential::Inline(SecretString::from("{}")),
    )
    .unwrap();
    assert_eq!(client.api_base, "https://vw.example.com/api");
    assert_eq!(
      client.identity_base,
      "https://vw.example.com/identity"
    );
    assert_eq!(
      client.session_cache_key.as_deref(),
      Some("secprov_1")
    );
    let again = Bitwarden::from_provider(
      &record,
      ProviderCredential::Inline(SecretString::from("{}")),
    )
    .unwrap();
    assert_eq!(
      client.device_id, again.device_id,
      "stable per provider"
    );
    let mut cloud = record.clone();
    cloud.auth_endpoint =
      Some("https://identity.bitwarden.com/".into());
    cloud.id.0 = String::new();
    let cloud = Bitwarden::from_provider(
      &cloud,
      ProviderCredential::Inline(SecretString::from("{}")),
    )
    .unwrap();
    assert_eq!(cloud.identity_base, "https://identity.bitwarden.com");
    assert!(
      cloud.session_cache_key.is_none(),
      "candidates never share"
    );
    let provider = KeyProviderRecord {
      id: cicada_client::entities::key_provider::KeyProviderId(
        String::from("keyprov_1"),
      ),
      name: "bw-kp".into(),
      kind:
        cicada_client::entities::key_provider::KeyProviderKind::Bitwarden,
      endpoint: "https://vw.example.com".into(),
      auth_endpoint: None,
      kms_id: None,
      credential_id: Some("user.abc".into()),
      credential_set: false,
      encryption_key: None,
      token_path: Some("/run/secrets/bw.json".into()),
      certificate_path: None,
      certificate_key_path: None,
      archived: None,
      created_at: Default::default(),
      updated_at: Default::default(),
    };
    let key_client =
      Bitwarden::from_key_provider(&provider, None).unwrap();
    assert_eq!(
      key_client.session_cache_key.as_deref(),
      Some("keyprov_1")
    );
    assert!(
      Bitwarden::from_key_provider(
        &provider,
        Some(KeyCredential {
          token: Some(SecretString::from("tok")),
          certificate: None,
          password: None,
        })
      )
      .is_err(),
      "an inline credential needs both parts"
    );
    let mut missing = record.clone();
    missing.credential_id = None;
    assert!(
      Bitwarden::from_provider(
        &missing,
        ProviderCredential::Inline(SecretString::from("{}"))
      )
      .is_err()
    );
  }

  #[tokio::test]
  async fn sessions_are_shared_per_provider_and_forgettable() {
    let slot =
      SESSIONS.entry("secprov_t".to_string()).or_default().clone();
    assert!(slot.lock().await.session.is_none());
    forget_session("secprov_t");
    assert!(!SESSIONS.contains_key("secprov_t"));
  }
}
