use axum::{Extension, Router, extract::Path, routing::post};
use cicada_client::api::{write::*, ws::ChangeEvent};
use futures_util::future::BoxFuture;
use mogh_error::anyhow::Context as _;
use mogh_error::{
  AddStatusCodeError as _, Json, Response, StatusCode, Variant,
  variant_request,
};
use mogh_resolver::Resolve;
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Transaction};
use strum::{Display, EnumDiscriminants, EnumIter};
use tracing::Instrument as _;
use typeshare::typeshare;
use ulid::Ulid;

use cicada_client::entities::{
  encryption_key::EncryptionKeyId,
  environment::EnvironmentRecord,
  filesystem::FilesystemRecord,
  log::{LogOperation, LogTargetKind},
  typeid::{ResourceId, decode_any},
};

use crate::{
  audit::{self, AuditTarget},
  auth::{
    middleware::{ApiKeySession, Client, DeviceSession},
    token::TokenSession,
  },
};
use mogh_auth_server::middleware::AuthenticatedAt;

pub mod api_key;
pub mod api_token;
pub mod checkpoint;
pub mod device;
pub mod encryption_key;
pub mod environment;
mod events;
pub mod filesystem;
mod folder_sync;
pub mod login_provider;
pub mod node;
pub mod onboarding_key;
mod owned_credential;
pub mod policy;
pub mod provider;
mod provider_rules;
pub mod recovery_key;
pub mod role;
pub mod secret;
pub mod secret_mapping;
pub mod signing_key;
pub mod trusted_issuer;
pub mod user;

pub struct WriteArgs {
  pub(crate) client: Client,
  /// The client request ip (forwarding headers honored from the
  /// trusted proxies only): [UpdateUser] refuses a self-applied
  /// `cidr_whitelist` that excludes it.
  pub(crate) ip: std::net::IpAddr,
  /// The api key behind a key-authenticated request
  /// ([CreateApiToken] mints from it).
  pub(crate) api_key: Option<ApiKeySession>,
  /// The token session when the request authenticated with a
  /// short lived api token (the token self-ops act on it).
  pub(crate) token: Option<TokenSession>,
  /// The key a device request was signed with (every device
  /// request has one: the http signature, or the websocket
  /// session's key for tunneled requests).
  /// [RetireOtherDevicePublicKeys] keeps it and removes the rest.
  pub(crate) device_key: Option<DeviceSession>,
  /// When the user logged in, for a request authenticated with a
  /// session jwt (`JwtClaims::authenticated_at`, as the auth server
  /// attaches it: `AuthenticatedAt`). None for the credentials
  /// without a login: api keys and their tokens, signing keys,
  /// devices, onboarding and recovery keys. See
  /// [WriteArgs::require_recent_login].
  pub(crate) authenticated_at: Option<u64>,
}

impl WriteArgs {
  /// Refuses (403 "Reauthentication required ...", the text
  /// mogh_ui's reauthentication prompt recognizes) a write from a
  /// session whose user logged in longer than
  /// `reauthentication_window_seconds` ago (decision D16). For the
  /// writes minting lasting access (an admin user, onboarding and
  /// recovery keys, devices and device keys) and the ones widening
  /// an existing credential's reach (enabling a user or a key again,
  /// widening a whitelist, granting admin): the auth management api
  /// asks the same of its credential changes, and without it a
  /// leaked session jwt (valid for `jwt_ttl`, a day by default)
  /// would mint lasting access long after the login. A credential
  /// without a login (api keys, their tokens, signing keys: the
  /// automation's) passes, as does a window of 0. Narrowing never
  /// asks for it.
  pub(crate) fn require_recent_login(
    &self,
  ) -> mogh_error::Result<()> {
    mogh_auth_server::middleware::require_recent_login(
      &crate::auth::CicadaAuthImpl,
      self.authenticated_at,
    )
  }
}

/// Span field helpers for the handlers' `#[instrument]` fields. Every
/// handler lists its fields explicitly under `skip_all`, so request
/// fields carrying secret material (data, credentials, keys,
/// passwords) never reach the span.
///
/// A field holding what the client chose (an id, a name, a path, a
/// list of them) goes through one of these: the span shows up to
/// [BOUNDED_CHARS] characters of it, then `…` and the length of the
/// whole in bytes, as cicada_client's `Bounded` shows an id in an
/// error. The span's fields go into every log line and every trace
/// export of the request, and a request body may be 2 MiB (a
/// device's tunneled one 64 MiB): recorded whole, one junk id would
/// make each of those lines as long. The cut happens while the value
/// is written, so a long list is never written out whole into memory
/// first either.
///
/// Texts and joined lists are recorded as strings (a log line quotes
/// and escapes them, as it did the bare fields), lists recorded with
/// `?` keep their debug form through [debug].
///
/// [BOUNDED_CHARS]: cicada_client::entities::typeid::BOUNDED_CHARS
pub(crate) mod span {
  use std::fmt::{self, Write};

  use cicada_client::entities::typeid::{BOUNDED_CHARS, ResourceId};

  /// Writes the first [BOUNDED_CHARS] characters of what is written
  /// through it to `out` and counts the bytes of all of it.
  struct Limit<'a, W: ?Sized> {
    out: &'a mut W,
    chars: usize,
    shown: usize,
    bytes: usize,
  }

  impl<W: Write + ?Sized> Write for Limit<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
      self.bytes += s.len();
      let room = BOUNDED_CHARS - self.chars;
      if room == 0 {
        return Ok(());
      }
      let (end, chars) = match s.char_indices().nth(room) {
        Some((end, _)) => (end, room),
        None => (s.len(), s.chars().count()),
      };
      self.chars += chars;
      self.shown += end;
      self.out.write_str(&s[..end])
    }
  }

  /// Writes `value` bounded to `out`: whole up to [BOUNDED_CHARS]
  /// characters, past that its start, `…` and its length in bytes.
  fn write_bounded<W: Write + ?Sized>(
    out: &mut W,
    value: fmt::Arguments<'_>,
  ) -> fmt::Result {
    let mut limit = Limit {
      out,
      chars: 0,
      shown: 0,
      bytes: 0,
    };
    limit.write_fmt(value)?;
    if limit.bytes > limit.shown {
      write!(limit.out, "… ({} bytes)", limit.bytes)?;
    }
    Ok(())
  }

  fn bounded(value: fmt::Arguments<'_>) -> String {
    let mut out = String::new();
    // Writing into a String fails only if a Display impl fails.
    let _ = write_bounded(&mut out, value);
    out
  }

  /// A text the client chose: a name, a path, a reference.
  pub(crate) fn text(text: &str) -> String {
    bounded(format_args!("{text}"))
  }

  /// An optional text the client chose (an update's new name, say).
  pub(crate) fn opt_text(text: &Option<String>) -> Option<String> {
    text.as_deref().map(self::text)
  }

  /// A resource id as its bare string (the id newtypes have no
  /// Display).
  pub(crate) fn id(id: &impl ResourceId) -> String {
    text(id.id_str())
  }

  pub(crate) fn opt_id(
    id: &Option<impl ResourceId>,
  ) -> Option<String> {
    id.as_ref().map(self::id)
  }

  /// A batch of ids, comma joined.
  pub(crate) fn ids(ids: &[impl ResourceId]) -> String {
    bounded(format_args!("{}", Joined(ids, ResourceId::id_str)))
  }

  /// A list of texts the client chose, comma joined.
  pub(crate) fn joined(texts: &[impl AsRef<str>]) -> String {
    bounded(format_args!("{}", Joined(texts, AsRef::as_ref)))
  }

  /// A value in its debug form (the lists recorded with `?`).
  pub(crate) fn debug<T: fmt::Debug>(
    value: &T,
  ) -> tracing::field::DebugValue<Debug<'_, T>> {
    tracing::field::debug(Debug(value))
  }

  pub(crate) struct Debug<'a, T>(&'a T);

  impl<T: fmt::Debug> fmt::Debug for Debug<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write_bounded(f, format_args!("{:?}", self.0))
    }
  }

  struct Joined<'a, T, F>(&'a [T], F);

  impl<T, F: Fn(&T) -> &str> fmt::Display for Joined<'_, T, F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      for (i, item) in self.0.iter().enumerate() {
        if i > 0 {
          f.write_char(',')?;
        }
        f.write_str((self.1)(item))?;
      }
      Ok(())
    }
  }

  #[cfg(test)]
  mod tests {
    use cicada_client::entities::{
      filesystem::FilesystemId, typeid::Bounded,
    };

    use super::*;

    #[test]
    fn short_values_are_recorded_whole() {
      assert_eq!(text(""), "");
      assert_eq!(text("prod"), "prod");
      let limit = "y".repeat(BOUNDED_CHARS);
      assert_eq!(text(&limit), limit);
      assert_eq!(opt_text(&None), None);
      assert_eq!(opt_text(&Some("a".into())).as_deref(), Some("a"));
      let a = FilesystemId("fs_a".into());
      let b = FilesystemId("fs_b".into());
      assert_eq!(id(&a), "fs_a");
      assert_eq!(opt_id(&Some(b.clone())).as_deref(), Some("fs_b"));
      assert_eq!(ids(&[a, b]), "fs_a,fs_b");
      let none: [FilesystemId; 0] = [];
      assert_eq!(ids(&none), "");
      assert_eq!(joined(&["dev", "prod"]), "dev,prod");
      assert_eq!(
        format!("{:?}", debug(&vec!["a", "b"])),
        r#"["a", "b"]"#
      );
      assert_eq!(format!("{:?}", debug(&None::<u8>)), "None");
    }

    #[test]
    fn long_values_show_their_start_and_length() {
      // A 2 MiB junk id, the most a request body carries.
      let junk = "x".repeat(2 * 1024 * 1024);
      let shown = format!("{}… (2097152 bytes)", "x".repeat(64));
      assert_eq!(text(&junk), shown);
      // The same form cicada_client's Bounded gives an id in an
      // error.
      assert_eq!(text(&junk), Bounded(&junk).to_string());
      assert_eq!(id(&FilesystemId(junk.clone())), shown);
      // One character past the limit is cut.
      let over = "y".repeat(BOUNDED_CHARS + 1);
      assert_eq!(
        text(&over),
        format!("{}… (65 bytes)", "y".repeat(BOUNDED_CHARS))
      );
      // Cut on a character, counted in bytes.
      let wide = "é".repeat(100);
      assert_eq!(
        text(&wide),
        format!("{}… (200 bytes)", "é".repeat(BOUNDED_CHARS))
      );
    }

    #[test]
    fn long_lists_are_cut_across_their_items() {
      let many = (0..100_000)
        .map(|i| FilesystemId(format!("fs_{i}")))
        .collect::<Vec<_>>();
      let all = many
        .iter()
        .map(|id| id.0.as_str())
        .collect::<Vec<_>>()
        .join(",");
      let recorded = ids(&many);
      assert!(recorded.len() < 100, "{recorded}");
      assert_eq!(
        recorded,
        format!("{}… ({} bytes)", &all[..BOUNDED_CHARS], all.len())
      );
      let names =
        many.iter().map(|id| id.0.clone()).collect::<Vec<_>>();
      assert_eq!(joined(&names), recorded);
      // The debug form is cut the same way, its quotes and all.
      let recorded = format!("{:?}", debug(&names));
      let whole = format!("{names:?}");
      assert_eq!(
        recorded,
        format!(
          "{}… ({} bytes)",
          &whole[..BOUNDED_CHARS],
          whole.len()
        )
      );
      // A newline in a recorded text stays a character of it (the
      // log line escapes it), and an escaped debug form counts the
      // escape.
      assert_eq!(text("a\nb"), "a\nb");
      assert_eq!(format!("{:?}", debug(&"a\nb")), r#""a\nb""#);
    }
  }
}

/// Whether two ids of one resource type name the same resource. Ids
/// decode case insensitively (`user_01j…` and `user_01J…` are one
/// row to every lookup), so a guard comparing a request's id with
/// another one ("not yourself", "not onto itself") compares the
/// decoded values: compared as strings, a re-cased id would walk
/// past it. An id that does not decode is equal to its own string
/// alone (its lookup fails with a 400 anyway).
pub(crate) fn same_id<T: ResourceId>(a: &T, b: &T) -> bool {
  match (a.to_u128(), b.to_u128()) {
    (Ok(a), Ok(b)) => a == b,
    _ => a.id_str() == b.id_str(),
  }
}

/// The attach rule on a reference to a key (an environment's, a
/// filesystem's, a checkpoint's): `encryption_key:attach` on it,
/// unless it is `current`, the key already there, which an update
/// may send again.
pub(crate) fn ensure_may_attach_key(
  access: &crate::permission::Access,
  key: &EncryptionKeyId,
  current: Option<&EncryptionKeyId>,
) -> mogh_error::Result<()> {
  if current.is_some_and(|current| same_id(current, key)) {
    return Ok(());
  }
  access.ensure(
    cicada_client::entities::capability::Capability::EncryptionKeyAttach,
    key,
  )
}

/// The order of every batch write's answer (each BatchDelete* and
/// BatchRestore*): the rows the request names, in the order it names
/// them (an id named twice at its first place, ids compared as
/// [same_id] compares them), then the rows the write took along
/// without being named (a folder's or an environment's descendants),
/// in the order the write returned them. The writes return database
/// order (`UPDATE` / `DELETE ... RETURNING`, an archive's active
/// rows apart from a purge's archived ones) or the order they ran
/// in (parents first for environments), which follow neither; a
/// client pairing the answer with its selection can rely on this.
/// A stable sort, `id` reading a row's id.
pub(crate) fn in_request_order<T, I: ResourceId>(
  rows: &mut [T],
  requested: &[I],
  id: impl Fn(&T) -> &I,
) {
  let key = |id: &I| -> Result<u128, String> {
    id.to_u128().map_err(|_| id.id_str().to_string())
  };
  let mut position = std::collections::HashMap::new();
  for (index, id) in requested.iter().enumerate() {
    position.entry(key(id)).or_insert(index);
  }
  rows.sort_by_cached_key(|row| {
    position.get(&key(id(row))).copied().unwrap_or(usize::MAX)
  });
}

/// A container whose writes encrypt under its container-wide key:
/// a filesystem (its files) or an environment (its secrets).
pub(crate) enum KeyedContainer<'a> {
  Filesystem(&'a FilesystemRecord),
  Environment(&'a EnvironmentRecord),
}

/// The key a write into the container encrypts under when the row
/// written has none yet: the container's. A container created
/// before any encryption key existed has none either: it adopts the
/// current default on its first write, pinned for the whole
/// container (a key pinned concurrently wins).
pub(crate) async fn container_write_key(
  container: KeyedContainer<'_>,
) -> mogh_error::Result<EncryptionKeyId> {
  let current = match container {
    KeyedContainer::Filesystem(filesystem) => {
      &filesystem.encryption_key
    }
    KeyedContainer::Environment(environment) => {
      &environment.encryption_key
    }
  };
  if let Some(id) = current {
    return Ok(id.clone());
  }
  let id = crate::db::query::encryption_key::default_encryption_key()
    .await?
    .id;
  match container {
    KeyedContainer::Filesystem(filesystem) => {
      crate::db::query::filesystem::pin_encryption_key(
        &filesystem.id,
        &id,
      )
      .await
    }
    KeyedContainer::Environment(environment) => {
      crate::db::query::environment::pin_encryption_key(
        &environment.id,
        &id,
      )
      .await
    }
  }
}

/// Trim an optional request string, mapping whitespace-only to
/// None. Shared by the write handlers' field normalization.
pub(crate) fn trimmed(field: Option<String>) -> Option<String> {
  field.and_then(|field| {
    let trimmed = field.trim();
    if trimmed.is_empty() {
      None
    } else {
      Some(trimmed.to_string())
    }
  })
}

/// Paths on the Core host are an admin's to set: the fields
/// naming a file Core reads (a provider's `token_path`,
/// `certificate_path` / `certificate_key_path`, a Disk key's
/// absolute `path`: a relative one stays inside the key directory)
/// or a local repository it clones (a filesystem provider endpoint
/// that is not an https url). Core sends a credential file's
/// contents to the provider's endpoint (a Vault token header, a
/// Barbican / KMS request, git basic auth), which the admin also
/// picks: any readable file (the JWT secret, enough to forge an
/// admin session; the database password; Disk key files) would
/// leave the host. A Disk key reads (and adopts) an existing key
/// file, or writes a new one.
///
/// 403 for anyone else when `new` (the trimmed request value) is set
/// and differs from `current` (the stored value; None on a create).
/// Leaving it out, re-sending the stored value, or clearing it (a
/// blank value, which the handlers pass as None) is open to every
/// admin: none of those points Core at a new file.
pub(crate) fn ensure_host_path_allowed(
  client: &Client,
  field: &str,
  new: Option<&str>,
  current: Option<&str>,
) -> mogh_error::Result<()> {
  let Some(new) = new.filter(|new| !new.is_empty()) else {
    return Ok(());
  };
  if current == Some(new) || client.is_admin_user() {
    return Ok(());
  }
  Err(
    mogh_error::anyhow::anyhow!(
      "Only an admin can set '{field}': it names a file on the \
      Core host for Core to read (a provider's credential file is \
      sent on to the provider's endpoint)"
    )
    .status_code(StatusCode::FORBIDDEN),
  )
}

/// The batch restore loop shared by the BatchRestore* handlers,
/// all or nothing: one transaction for the whole batch, `restore`
/// applied per id in request order on it, and the first failure
/// (unknown id, not archived, name race, ...) rolls every earlier
/// restore back and returns that error. The transaction commits
/// only after every id succeeded; the results come back in the
/// same order as the ids. Side effects that must not precede the
/// commit (cache invalidation, key initialization, decrypting the
/// response rows) belong in the handler after this returns.
///
/// `restore` returns a boxed future (an `async` closure would do,
/// but its higher-ranked borrow of the transaction trips the Send
/// check of the spawned dispatch):
/// `|tx, id| Box::pin(restore_on(tx, id))`.
pub(crate) async fn restore_all_in_tx<I, T>(
  ids: Vec<I>,
  mut restore: impl for<'a> FnMut(
    &'a mut Transaction<'static, Postgres>,
    I,
  )
    -> BoxFuture<'a, mogh_error::Result<T>>,
) -> mogh_error::Result<Vec<T>> {
  let mut tx = crate::db::pool()
    .begin()
    .await
    .context("Failed to begin batch restore transaction")?;
  let mut restored = Vec::with_capacity(ids.len());
  for id in ids {
    restored.push(restore(&mut tx, id).await?);
  }
  tx.commit()
    .await
    .context("Failed to commit batch restore transaction")?;
  Ok(restored)
}

#[typeshare]
#[derive(
  Debug, Clone, Serialize, Deserialize, Resolve, EnumDiscriminants,
)]
// EnumIter: the db tests' admin gate suite walks every method
// (its exhaustive match classifies each one, so a new request is
// classified there before the tests compile).
#[strum_discriminants(
  name(WriteRequestMethod),
  derive(Display, EnumIter)
)]
#[args(WriteArgs)]
#[response(Response)]
#[error(mogh_error::Error)]
#[serde(tag = "type", content = "params")]
pub(crate) enum WriteRequest {
  // ==== USER ====
  CreateUser(CreateUser),
  UpdateUser(UpdateUser),
  AssignUserGroups(AssignUserGroups),
  DeleteUser(DeleteUser),
  BatchDeleteUsers(BatchDeleteUsers),
  EndUserSessions(EndUserSessions),

  // ==== DEVICE ====
  CreateDevice(CreateDevice),
  UpdateDevice(UpdateDevice),
  AddDevicePublicKey(AddDevicePublicKey),
  RetireOtherDevicePublicKeys(RetireOtherDevicePublicKeys),
  DeleteDevice(DeleteDevice),
  BatchDeleteDevices(BatchDeleteDevices),
  SendDeviceCommand(SendDeviceCommand),
  ReportHookRun(ReportHookRun),

  // ==== ONBOARDING KEY ====
  CreateOnboardingKey(CreateOnboardingKey),
  UpdateOnboardingKey(UpdateOnboardingKey),
  DeleteOnboardingKey(DeleteOnboardingKey),
  BatchDeleteOnboardingKeys(BatchDeleteOnboardingKeys),

  // ==== RECOVERY KEY ====
  CreateRecoveryKey(CreateRecoveryKey),
  DeleteRecoveryKey(DeleteRecoveryKey),
  BatchDeleteRecoveryKeys(BatchDeleteRecoveryKeys),
  RecoverDevice(RecoverDevice),

  // ==== FILESYSTEM ====
  CreateFilesystem(CreateFilesystem),
  UpdateFilesystem(UpdateFilesystem),
  DeleteFilesystem(DeleteFilesystem),
  BatchDeleteFilesystems(BatchDeleteFilesystems),
  RestoreFilesystem(RestoreFilesystem),
  BatchRestoreFilesystems(BatchRestoreFilesystems),
  RefreshFilesystem(RefreshFilesystem),

  // ==== NODE ====
  CreateNode(CreateNode),
  UpdateNode(UpdateNode),
  UpdateNodeData(UpdateNodeData),
  UpdateNodeDataBytes(UpdateNodeDataBytes),
  SyncFilesystemFiles(SyncFilesystemFiles),
  RotateNodeEnvelopeKey(RotateNodeEnvelopeKey),
  MoveNode(MoveNode),
  CopyNode(CopyNode),
  DeleteNode(DeleteNode),
  BatchDeleteNodes(BatchDeleteNodes),
  RestoreNode(RestoreNode),
  BatchRestoreNodes(BatchRestoreNodes),

  // ==== CHECKPOINT ====
  UpdateCheckpoint(UpdateCheckpoint),
  UpdateCheckpointEncryptionKey(UpdateCheckpointEncryptionKey),
  RotateCheckpointEnvelopeKey(RotateCheckpointEnvelopeKey),
  DeleteCheckpoint(DeleteCheckpoint),
  BatchDeleteCheckpoints(BatchDeleteCheckpoints),

  // ==== ENVIRONMENT ====
  CreateEnvironment(CreateEnvironment),
  UpdateEnvironment(UpdateEnvironment),
  DeleteEnvironment(DeleteEnvironment),
  BatchDeleteEnvironments(BatchDeleteEnvironments),
  RestoreEnvironment(RestoreEnvironment),
  BatchRestoreEnvironments(BatchRestoreEnvironments),

  // ==== SECRET ====
  CreateSecret(CreateSecret),
  UpdateSecret(UpdateSecret),
  UpdateSecretData(UpdateSecretData),
  UpdateEnvironmentEnvFile(UpdateEnvironmentEnvFile),
  RotateSecretEnvelopeKey(RotateSecretEnvelopeKey),
  DeleteSecret(DeleteSecret),
  BatchDeleteSecrets(BatchDeleteSecrets),
  RestoreSecret(RestoreSecret),
  BatchRestoreSecrets(BatchRestoreSecrets),

  // ==== SECRET MAPPING ====
  CreateSecretMapping(CreateSecretMapping),
  UpdateSecretMapping(UpdateSecretMapping),
  TestSecretMapping(TestSecretMapping),
  DeleteSecretMapping(DeleteSecretMapping),
  BatchDeleteSecretMappings(BatchDeleteSecretMappings),

  // ==== PROVIDER ====
  CreateProvider(CreateProvider),
  UpdateProvider(UpdateProvider),
  UpdateProviderEncryptionKey(UpdateProviderEncryptionKey),
  RotateProviderEnvelopeKey(RotateProviderEnvelopeKey),
  TestProvider(TestProvider),
  TestRepository(TestRepository),
  RefreshProvider(RefreshProvider),
  DeleteProvider(DeleteProvider),
  BatchDeleteProviders(BatchDeleteProviders),
  RestoreProvider(RestoreProvider),
  BatchRestoreProviders(BatchRestoreProviders),

  // ==== LOGIN PROVIDER ====
  RotateLoginProviderEnvelopeKey(RotateLoginProviderEnvelopeKey),

  // ==== TRUSTED ISSUER ====
  RotateTrustedIssuerEnvelopeKey(RotateTrustedIssuerEnvelopeKey),

  // ==== ENCRYPTION KEY ====
  CreateEncryptionKey(CreateEncryptionKey),
  UpdateEncryptionKey(UpdateEncryptionKey),
  InitializeEncryptionKey(InitializeEncryptionKey),
  UninitializeEncryptionKey(UninitializeEncryptionKey),
  RotateEncryptionKey(RotateEncryptionKey),
  DeleteEncryptionKey(DeleteEncryptionKey),
  BatchDeleteEncryptionKeys(BatchDeleteEncryptionKeys),
  RestoreEncryptionKey(RestoreEncryptionKey),
  BatchRestoreEncryptionKeys(BatchRestoreEncryptionKeys),

  // ==== POLICY ====
  CreatePolicy(CreatePolicy),
  UpdatePolicy(UpdatePolicy),
  DeletePolicy(DeletePolicy),
  BatchDeletePolicies(BatchDeletePolicies),

  // ==== ROLE ====
  CreateRole(CreateRole),
  UpdateRole(UpdateRole),
  ResetRole(ResetRole),
  DeleteRole(DeleteRole),
  BatchDeleteRoles(BatchDeleteRoles),

  // ==== API KEY ====
  UpdateApiKey(UpdateApiKey),
  BatchDeleteApiKeys(BatchDeleteApiKeys),

  // ==== SIGNING KEY ====
  UpdateSigningKey(UpdateSigningKey),
  BatchDeleteSigningKeys(BatchDeleteSigningKeys),

  // ==== API TOKEN ====
  CreateApiToken(CreateApiToken),
  RenewApiToken(RenewApiToken),
  RevokeApiToken(RevokeApiToken),
}

/// What a write request addresses, for the audit trail
/// ([WriteRequest::audit_targets]).
#[derive(Default)]
pub(crate) struct WriteTargets {
  /// One record each. A batch request's: one per distinct id
  /// ([AuditTarget::ids]).
  pub(crate) targets: Vec<AuditTarget>,
  /// How many ids a batch request named, repeated and malformed
  /// ones included; None for every other request. A refused batch
  /// is recorded as one row saying it, see [record_write].
  pub(crate) batch: Option<usize>,
}

impl WriteTargets {
  fn batch<T: ResourceId>(
    kind: LogTargetKind,
    ids: &[T],
  ) -> WriteTargets {
    WriteTargets {
      targets: AuditTarget::ids(kind, ids),
      batch: Some(ids.len()),
    }
  }
}

impl FromIterator<AuditTarget> for WriteTargets {
  fn from_iter<I: IntoIterator<Item = AuditTarget>>(
    targets: I,
  ) -> WriteTargets {
    WriteTargets {
      targets: targets.into_iter().collect(),
      batch: None,
    }
  }
}

impl WriteRequest {
  /// The resources the request addresses, for the audit trail.
  /// Batch requests return one target per distinct id, producing
  /// one audit record per resource (when the batch ran, see
  /// [record_write]).
  pub(crate) fn audit_targets(&self) -> WriteTargets {
    use LogTargetKind::*;
    use WriteRequest::*;
    let target = match self {
      // ==== USER ====
      CreateUser(r) => AuditTarget::name(User, &r.username),
      UpdateUser(r) => AuditTarget::id(User, &r.id),
      AssignUserGroups(r) => AuditTarget::user_ref(&r.user),
      DeleteUser(r) => AuditTarget::id(User, &r.id),
      BatchDeleteUsers(r) => {
        return WriteTargets::batch(User, &r.ids);
      }
      // None: the caller's own, which the record's actor names.
      EndUserSessions(r) => {
        r.id.as_ref().and_then(|id| AuditTarget::id(User, id))
      }

      // ==== DEVICE ====
      CreateDevice(r) => AuditTarget::name(Device, &r.name),
      UpdateDevice(r) => AuditTarget::id(Device, &r.id),
      // The device self-ops name no target: the actor is the
      // device itself, and the record carries the actor.
      // ReportHookRun is not recorded at all (see audit_operation).
      AddDevicePublicKey(_)
      | RetireOtherDevicePublicKeys(_)
      | ReportHookRun(_) => {
        return WriteTargets::default();
      }
      DeleteDevice(r) => AuditTarget::id(Device, &r.id),
      BatchDeleteDevices(r) => {
        return WriteTargets::batch(Device, &r.ids);
      }
      SendDeviceCommand(r) => AuditTarget::id(Device, &r.device),

      // ==== ONBOARDING KEY ====
      CreateOnboardingKey(r) => {
        AuditTarget::name(OnboardingKey, &r.name)
      }
      UpdateOnboardingKey(r) => AuditTarget::id(OnboardingKey, &r.id),
      DeleteOnboardingKey(r) => AuditTarget::id(OnboardingKey, &r.id),
      BatchDeleteOnboardingKeys(r) => {
        return WriteTargets::batch(OnboardingKey, &r.ids);
      }

      // ==== RECOVERY KEY ====
      // A new recovery key is recorded against its device (its
      // target), so the logs filtered by the device show it was
      // handed one.
      CreateRecoveryKey(r) => AuditTarget::id(Device, &r.device),
      DeleteRecoveryKey(r) => AuditTarget::id(RecoveryKey, &r.id),
      BatchDeleteRecoveryKeys(r) => {
        return WriteTargets::batch(RecoveryKey, &r.ids);
      }
      // The request names no device: the dispatcher targets the
      // one the recovery key recovers.
      RecoverDevice(_) => return WriteTargets::default(),

      // ==== FILESYSTEM ====
      CreateFilesystem(r) => AuditTarget::name(Filesystem, &r.name),
      UpdateFilesystem(r) => AuditTarget::id(Filesystem, &r.id),
      DeleteFilesystem(r) => AuditTarget::id(Filesystem, &r.id),
      BatchDeleteFilesystems(r) => {
        return WriteTargets::batch(Filesystem, &r.ids);
      }
      RestoreFilesystem(r) => AuditTarget::id(Filesystem, &r.id),
      BatchRestoreFilesystems(r) => {
        return WriteTargets::batch(Filesystem, &r.ids);
      }
      RefreshFilesystem(r) => AuditTarget::id(Filesystem, &r.id),

      // ==== NODE ====
      CreateNode(r) => AuditTarget::node_name(&r.name, &r.filesystem),
      UpdateNode(r) => AuditTarget::id(Node, &r.id),
      UpdateNodeData(r) => AuditTarget::id(Node, &r.id),
      // The write addresses one node by inode: enrichment
      // resolves it, so a FUSE write shows under the file rather
      // than only its filesystem.
      UpdateNodeDataBytes(r) => {
        AuditTarget::node(audit::NodeLocator::Find(
          cicada_client::api::read::FindNode::with_inode(
            r.filesystem.clone(),
            r.inode,
            r.interpolated,
            r.environments.clone(),
          ),
        ))
      }
      // The filesystem-level record; the resolver records one
      // Create / Update / Delete per node it actually changed.
      SyncFilesystemFiles(r) => {
        AuditTarget::id(Filesystem, &r.filesystem)
      }
      RotateNodeEnvelopeKey(r) => AuditTarget::id(Node, &r.id),
      // Enrichment fills the node's owning filesystem after the
      // move, so cross filesystem moves record the destination.
      MoveNode(r) => AuditTarget::id(Node, &r.id),
      // The source (by id) and the copy the request creates (by
      // name): the created id is lifted onto the name target by
      // the dispatch, and enrichment fills in its filesystem.
      CopyNode(r) => {
        return [
          AuditTarget::id(Node, &r.id),
          AuditTarget::name(Node, &r.name),
        ]
        .into_iter()
        .flatten()
        .collect();
      }
      DeleteNode(r) => AuditTarget::id(Node, &r.id),
      BatchDeleteNodes(r) => {
        return WriteTargets::batch(Node, &r.ids);
      }
      RestoreNode(r) => AuditTarget::id(Node, &r.id),
      BatchRestoreNodes(r) => {
        return WriteTargets::batch(Node, &r.ids);
      }

      // ==== CHECKPOINT ====
      UpdateCheckpoint(r) => AuditTarget::id(Checkpoint, &r.id),
      UpdateCheckpointEncryptionKey(r) => {
        AuditTarget::id(Checkpoint, &r.id)
      }
      RotateCheckpointEnvelopeKey(r) => {
        AuditTarget::id(Checkpoint, &r.id)
      }
      DeleteCheckpoint(r) => AuditTarget::id(Checkpoint, &r.id),
      BatchDeleteCheckpoints(r) => {
        return WriteTargets::batch(Checkpoint, &r.ids);
      }

      // ==== ENVIRONMENT ====
      CreateEnvironment(r) => AuditTarget::name(Environment, &r.name),
      UpdateEnvironment(r) => AuditTarget::id(Environment, &r.id),
      DeleteEnvironment(r) => AuditTarget::id(Environment, &r.id),
      BatchDeleteEnvironments(r) => {
        return WriteTargets::batch(Environment, &r.ids);
      }
      RestoreEnvironment(r) => AuditTarget::id(Environment, &r.id),
      BatchRestoreEnvironments(r) => {
        return WriteTargets::batch(Environment, &r.ids);
      }

      // ==== SECRET ====
      // The created secret, carrying its environment: the record
      // shows in the environment's trail without a second row.
      CreateSecret(r) => AuditTarget::name(Secret, &r.name)
        .map(|target| target.in_environment(&r.environment)),
      UpdateSecret(r) => AuditTarget::id(Secret, &r.id),
      UpdateSecretData(r) => AuditTarget::id(Secret, &r.id),
      // The environment-level record; the resolver records one
      // Create / Update / Delete per secret it actually changed.
      UpdateEnvironmentEnvFile(r) => {
        AuditTarget::environment_ref(&r.environment.0)
      }
      RotateSecretEnvelopeKey(r) => AuditTarget::id(Secret, &r.id),
      DeleteSecret(r) => AuditTarget::id(Secret, &r.id),
      BatchDeleteSecrets(r) => {
        return WriteTargets::batch(Secret, &r.ids);
      }
      RestoreSecret(r) => AuditTarget::id(Secret, &r.id),
      BatchRestoreSecrets(r) => {
        return WriteTargets::batch(Secret, &r.ids);
      }

      // ==== SECRET MAPPING ====
      CreateSecretMapping(r) => {
        AuditTarget::name(SecretMapping, &r.name)
      }
      UpdateSecretMapping(r) => AuditTarget::id(SecretMapping, &r.id),
      TestSecretMapping(r) => AuditTarget::id(SecretMapping, &r.id),
      DeleteSecretMapping(r) => AuditTarget::id(SecretMapping, &r.id),
      BatchDeleteSecretMappings(r) => {
        return WriteTargets::batch(SecretMapping, &r.ids);
      }

      // ==== PROVIDER ====
      CreateProvider(r) => AuditTarget::name(Provider, &r.name),
      UpdateProvider(r) => AuditTarget::id(Provider, &r.id),
      UpdateProviderEncryptionKey(r) => {
        AuditTarget::id(Provider, &r.id)
      }
      RotateProviderEnvelopeKey(r) => {
        AuditTarget::id(Provider, &r.id)
      }
      TestProvider(r) => AuditTarget::id(Provider, &r.id),
      TestRepository(r) => AuditTarget::id(Provider, &r.provider),
      RefreshProvider(r) => AuditTarget::id(Provider, &r.id),
      DeleteProvider(r) => AuditTarget::id(Provider, &r.id),
      BatchDeleteProviders(r) => {
        return WriteTargets::batch(Provider, &r.ids);
      }
      RestoreProvider(r) => AuditTarget::id(Provider, &r.id),
      BatchRestoreProviders(r) => {
        return WriteTargets::batch(Provider, &r.ids);
      }

      // ==== LOGIN PROVIDER ====
      RotateLoginProviderEnvelopeKey(r) => {
        AuditTarget::id(LoginProvider, &r.id)
      }

      // ==== TRUSTED ISSUER ====
      RotateTrustedIssuerEnvelopeKey(r) => {
        AuditTarget::id(TrustedIssuer, &r.id)
      }

      // ==== ENCRYPTION KEY ====
      CreateEncryptionKey(r) => {
        AuditTarget::name(EncryptionKey, &r.name)
      }
      UpdateEncryptionKey(r) => AuditTarget::id(EncryptionKey, &r.id),
      InitializeEncryptionKey(r) => {
        AuditTarget::id(EncryptionKey, &r.id)
      }
      UninitializeEncryptionKey(r) => {
        AuditTarget::id(EncryptionKey, &r.id)
      }
      RotateEncryptionKey(r) => {
        return [
          AuditTarget::id(EncryptionKey, &r.from),
          AuditTarget::id(EncryptionKey, &r.to),
        ]
        .into_iter()
        .flatten()
        .collect();
      }
      DeleteEncryptionKey(r) => AuditTarget::id(EncryptionKey, &r.id),
      BatchDeleteEncryptionKeys(r) => {
        return WriteTargets::batch(EncryptionKey, &r.ids);
      }
      RestoreEncryptionKey(r) => {
        AuditTarget::id(EncryptionKey, &r.id)
      }
      BatchRestoreEncryptionKeys(r) => {
        return WriteTargets::batch(EncryptionKey, &r.ids);
      }

      // ==== POLICY ====
      CreatePolicy(r) => AuditTarget::name(Policy, &r.name),
      UpdatePolicy(r) => AuditTarget::id(Policy, &r.id),
      DeletePolicy(r) => AuditTarget::id(Policy, &r.id),
      BatchDeletePolicies(r) => {
        return WriteTargets::batch(Policy, &r.ids);
      }

      // ==== ROLE ====
      CreateRole(r) => AuditTarget::name(Role, &r.name),
      // By id, or a built-in role by its name.
      UpdateRole(r) => AuditTarget::role_ref(&r.id.0),
      ResetRole(r) => AuditTarget::role_ref(&r.id.0),
      DeleteRole(r) => AuditTarget::id(Role, &r.id),
      BatchDeleteRoles(r) => {
        return WriteTargets::batch(Role, &r.ids);
      }

      // ==== API KEY ====
      UpdateApiKey(r) => AuditTarget::id(ApiKey, &r.id),
      BatchDeleteApiKeys(r) => {
        return WriteTargets::batch(ApiKey, &r.ids);
      }

      // ==== SIGNING KEY ====
      UpdateSigningKey(r) => AuditTarget::id(SigningKey, &r.id),
      BatchDeleteSigningKeys(r) => {
        return WriteTargets::batch(SigningKey, &r.ids);
      }

      // ==== API TOKEN ====
      // Mint / renew / self-revoke address no persisted named
      // resource: the record carries the actor and method alone.
      CreateApiToken(_) | RenewApiToken(_) => {
        return WriteTargets::default();
      }
      // A revoke by id addresses that token row.
      RevokeApiToken(r) => match &r.id {
        Some(id) => AuditTarget::id(ApiToken, id),
        None => return WriteTargets::default(),
      },
    };
    target.into_iter().collect()
  }

  /// The operation class recorded to the audit trail, or None for
  /// the one write the trail does not record: a device reporting a
  /// hook run (ReportHookRun), whose record *is* the hook run log —
  /// auditing it would mint one trail row per hook attempt beside
  /// it. Delete records on archivable resources are refined to
  /// Archive at record time when the request archived instead of
  /// removed (see `crate::audit`). Exhaustive on purpose: new
  /// request variants must pick a class (or explicitly none) here.
  fn audit_operation(&self) -> Option<LogOperation> {
    use WriteRequestMethod::*;
    Some(match WriteRequestMethod::from(self) {
      // Self-telemetry with its own table (hook_runs), see above.
      ReportHookRun => return None,

      // Requests creating a resource (CopyNode creates the copy).
      CreateUser | CreateDevice | CreateOnboardingKey
      | CreateRecoveryKey | CreateFilesystem | CreateNode
      | CopyNode | CreateEnvironment | CreateSecret
      | CreateSecretMapping | CreateProvider
      | CreateEncryptionKey | CreatePolicy | CreateRole
      | CreateApiToken => LogOperation::Create,

      // Requests removing (or, for archivable kinds, archiving) a
      // resource.
      DeleteUser
      | BatchDeleteUsers
      | DeleteDevice
      | BatchDeleteDevices
      | DeleteOnboardingKey
      | BatchDeleteOnboardingKeys
      | DeleteRecoveryKey
      | BatchDeleteRecoveryKeys
      | DeleteFilesystem
      | BatchDeleteFilesystems
      | DeleteNode
      | BatchDeleteNodes
      | DeleteCheckpoint
      | BatchDeleteCheckpoints
      | DeleteEnvironment
      | BatchDeleteEnvironments
      | DeleteSecret
      | BatchDeleteSecrets
      | DeleteSecretMapping
      | BatchDeleteSecretMappings
      | DeleteProvider
      | BatchDeleteProviders
      | DeleteEncryptionKey
      | BatchDeleteEncryptionKeys
      | DeletePolicy
      | BatchDeletePolicies
      | DeleteRole
      | BatchDeleteRoles
      | BatchDeleteApiKeys
      | BatchDeleteSigningKeys
      | RevokeApiToken => LogOperation::Delete,

      // Everything else acts on an existing resource: updates,
      // moves, restores, rotations, refreshes, inits, tests.
      UpdateUser
      | AssignUserGroups
      | EndUserSessions
      | UpdateDevice
      | AddDevicePublicKey
      | RetireOtherDevicePublicKeys
      | SendDeviceCommand
      | UpdateOnboardingKey
      | RecoverDevice
      | UpdateFilesystem
      | RestoreFilesystem
      | BatchRestoreFilesystems
      | RefreshFilesystem
      | UpdateNode
      | UpdateNodeData
      | UpdateNodeDataBytes
      | SyncFilesystemFiles
      | RotateNodeEnvelopeKey
      | MoveNode
      | RestoreNode
      | BatchRestoreNodes
      | UpdateCheckpoint
      | UpdateCheckpointEncryptionKey
      | RotateCheckpointEnvelopeKey
      | UpdateEnvironment
      | RestoreEnvironment
      | BatchRestoreEnvironments
      | UpdateSecret
      | UpdateSecretData
      | UpdateEnvironmentEnvFile
      | RotateSecretEnvelopeKey
      | RestoreSecret
      | BatchRestoreSecrets
      | UpdateSecretMapping
      | TestSecretMapping
      | UpdateProvider
      | UpdateProviderEncryptionKey
      | RotateProviderEnvelopeKey
      | TestProvider
      | TestRepository
      | RefreshProvider
      | RestoreProvider
      | BatchRestoreProviders
      | RotateLoginProviderEnvelopeKey
      | RotateTrustedIssuerEnvelopeKey
      | UpdateEncryptionKey
      | InitializeEncryptionKey
      | UninitializeEncryptionKey
      | RotateEncryptionKey
      | RestoreEncryptionKey
      | BatchRestoreEncryptionKeys
      | UpdatePolicy
      | UpdateRole
      | ResetRole
      | UpdateApiKey
      | UpdateSigningKey
      | RenewApiToken => LogOperation::Update,
    })
  }
}

pub fn router() -> Router {
  Router::new()
    .route("/", post(handler))
    .route("/{variant}", post(variant_handler))
    .layer(axum::middleware::from_fn(
      crate::auth::middleware::authenticate_request_with_tokens::<
        true,
      >,
    ))
}

// Every argument is an extractor.
#[allow(clippy::too_many_arguments)]
async fn variant_handler(
  client: Extension<Client>,
  ip: mogh_auth_server::request_ip::RequestIp,
  api_key: Option<Extension<ApiKeySession>>,
  token: Option<Extension<TokenSession>>,
  device_key: Option<Extension<DeviceSession>>,
  authenticated_at: AuthenticatedAt,
  headers: axum::http::HeaderMap,
  Path(Variant { variant }): Path<Variant>,
  Json(params): Json<serde_json::Value>,
) -> mogh_error::Result<axum::response::Response> {
  let req: WriteRequest = variant_request(&variant, params)?;
  handler(
    client,
    ip,
    api_key,
    token,
    device_key,
    authenticated_at,
    headers,
    Json(req),
  )
  .await
}

#[allow(clippy::too_many_arguments)]
async fn handler(
  Extension(client): Extension<Client>,
  mogh_auth_server::request_ip::RequestIp(ip): mogh_auth_server::request_ip::RequestIp,
  api_key: Option<Extension<ApiKeySession>>,
  token: Option<Extension<TokenSession>>,
  device_key: Option<Extension<DeviceSession>>,
  // The login of a session (None for the credentials without one),
  // attached by the auth middleware: see
  // [WriteArgs::require_recent_login].
  AuthenticatedAt(authenticated_at): AuthenticatedAt,
  headers: axum::http::HeaderMap,
  Json(request): Json<WriteRequest>,
) -> mogh_error::Result<axum::response::Response> {
  // A request carrying its caller's trace context runs under a
  // span joined to it, see [crate::api::request_span].
  let span = crate::api::request_span(
    crate::api::traceparent(&client, &headers),
    || {
      let method: WriteRequestMethod = (&request).into();
      info_span!(
        parent: None,
        "WriteRequest",
        %method,
        client = %client,
        requires = %request.requirement()
      )
    },
  );
  // Tracked: Core waits for a write whose client went away before
  // it exits (crate::tasks).
  let res = crate::tasks::spawn(
    dispatch(
      request,
      client,
      ip,
      api_key.map(|Extension(api_key)| api_key),
      token.map(|Extension(token)| token),
      device_key.map(|Extension(device_key)| device_key),
      authenticated_at,
    )
    .instrument(span),
  )
  .await
  .context("failure in spawned task");

  res?
}

tokio::task_local! {
  /// The change events of the write [dispatch] is resolving, for
  /// [committed].
  static CHANGE_EVENTS: Vec<ChangeEvent>;
}

/// Announces the change events of the write being resolved now. A
/// write committing its work in parts (a secret or a chunk of files
/// at a time, a copy node by node, a move or rename before the key
/// rotation following it) calls it after each commit: the devices
/// then hear of what committed even when a later part fails the
/// request, where the dispatcher's own publication, on success only,
/// would leave them on the old contents until their next poll. A
/// repeat costs nothing: the events pending on a device's
/// connection are coalesced before they are sent (the event
/// debounce of [crate::ws]). Outside a dispatch it does nothing (the
/// Vault compatible api runs the resolvers itself and publishes its
/// own events).
pub(crate) fn committed() {
  let _ = CHANGE_EVENTS.try_with(|events| {
    crate::ws::events::publish_many(events.clone())
  });
}

/// Transport-agnostic write dispatch: auditing, resolution, and
/// change-event publication for one request on behalf of an
/// authenticated client. The HTTP handler and the device websocket
/// both come through here, spawned so the write finishes even if
/// the client disconnects.
pub(crate) async fn dispatch(
  request: WriteRequest,
  client: Client,
  ip: std::net::IpAddr,
  api_key: Option<ApiKeySession>,
  token: Option<TokenSession>,
  device_key: Option<DeviceSession>,
  authenticated_at: Option<u64>,
) -> mogh_error::Result<axum::response::Response> {
  let req_id = Ulid::generate();
  let method: WriteRequestMethod = (&request).into();

  let WriteTargets { mut targets, batch } = request.audit_targets();
  // A recovery key's records also target the device it recovers.
  let recovered = match &client {
    Client::RecoveryKey(_, device) => {
      AuditTarget::id(LogTargetKind::Device, &device.id)
    }
    _ => None,
  };
  let operation = request.audit_operation();

  // An onboarding key exists to register its device and nothing
  // else, and a recovery key to recover its device, so everything
  // else is refused up front, like the read dispatcher's blanket
  // guard. The handlers gate this as well, but the batch writes
  // would answer an empty 200 [] instead of 403. Recorded like
  // every other refused write: any other write of such a key is
  // misuse by definition (a key leaked from an image, probing),
  // and the trail filtered by the key has to show it.
  if let Err(e) = key_client_guard(&client, &request) {
    warn!(
      "WRITE REQUEST {req_id} | METHOD: {method} | {client} | ERROR: {:#}",
      e.error
    );
    record_write(
      operation,
      method,
      &client,
      ip,
      WriteTargets { targets, batch },
      recovered,
      Some(&e),
      None,
    );
    return Err(e);
  }

  info!("WRITE REQUEST {req_id} | METHOD: {method} | {client}",);

  // The name of a row this request removes has to be taken now.
  if operation == Some(LogOperation::Delete) {
    audit::snapshot_names(&mut targets).await;
  }
  // Computed before the resolve: deletes need the rows still
  // present to narrow the events. Published on success, and by a
  // write committing in parts after each part ([committed]), so a
  // failure after one still announces what committed. With no
  // device connected there is nobody to notify, so the resolution
  // (which may query) is skipped entirely.
  let change_events = if crate::ws::registry::is_empty() {
    Vec::new()
  } else {
    request.change_events().await
  };
  // The checkpoints the retention removed on the way get records
  // of their own (see audit::record_pruned_checkpoints), and so do
  // the ids a batch left out (see record_write), the ones the client
  // may not act on noted as the batch dropped them. The resolution
  // (every write's future, a large one) is boxed: each scope around
  // it then holds a pointer, where an unoptimized build gave each its
  // own copy of the future, past the test threads' stack.
  let args = WriteArgs {
    client: client.clone(),
    ip,
    api_key,
    token,
    device_key,
    authenticated_at,
  };
  let resolution = Box::pin(request.resolve(&args));
  let ((res, pruned), refused) = CHANGE_EVENTS
    .scope(
      change_events.clone(),
      audit::collect_batch_refusals(
        crate::db::query::checkpoint::collect_pruned(resolution),
      ),
    )
    .await;
  let res = res.map_err(crate::db::sql::conflict_on_unique_violation);
  audit::record_pruned_checkpoints(method, &client, ip, pruned);

  if res.is_ok() {
    crate::ws::events::publish_many(change_events);
  }

  if let Err(e) = &res {
    warn!(
      "WRITE REQUEST {req_id} | METHOD: {method} | ERROR: {:#}",
      e.error
    );
  }

  // A create's audit target is extracted from the request, which
  // only carries the name — the id exists only in the response.
  // Lift it out so the record targets the created resource by id.
  let res = match res {
    Ok(res) if operation == Some(LogOperation::Create) => {
      let (res, created) = lift_created_id(res).await;
      if let Some(id) = created {
        audit::attach_created_id(&mut targets, id);
      }
      Ok(res)
    }
    res => res,
  };
  // A batch that ran acted on the resources its answer carries: the
  // batch rule leaves out what the client may not act on (and the
  // writes skip ids of no resource, or with nothing to be done), so
  // the records follow the answer, not the request.
  let (res, acted) = match res {
    Ok(res) if batch.is_some() && operation.is_some() => {
      let (res, acted) = lift_batch_ids(res).await;
      (Ok(res), acted.map(|acted| BatchActed { acted, refused }))
    }
    res => (res, None),
  };

  record_write(
    operation,
    method,
    &client,
    ip,
    WriteTargets { targets, batch },
    recovered,
    res.as_ref().err(),
    acted,
  );

  res.map(|res| res.0)
}

/// What a batch write that ran acted on, for its records
/// ([record_write]): the resources its answer carries (decoded ids),
/// and those it noted as left out because the client may not act on
/// them ([audit::refused_in_batch]).
struct BatchActed {
  acted: std::collections::HashSet<uuid::Uuid>,
  refused: std::collections::HashSet<uuid::Uuid>,
}

/// Records a write request ([audit::record]), one record per
/// target, plus `recovered` (the device a recovery key recovers).
///
/// A batch refused before it changed anything is the exception: one
/// record, not one per id ([audit::record_refused_batch]), else a
/// caller the gate refuses would have Core write a row for every
/// id its body carries. Every batch write runs in one statement or
/// one transaction, so a client error (the gate's 403, a
/// validation's 400 or 404, a conflict the transaction rolled back
/// on) left every row as it was. A server error may come after the
/// commit (reading the answer back), so it keeps a record per
/// target. The refused batch's record keeps the batch's target when
/// it names one resource, and `recovered`.
///
/// A batch that ran records one record per resource it acted on
/// (`acted`, the resources its answer carries), and ONE refused
/// record for the resources it names but left as they were
/// ([audit::record_left_out]): no record claims a write that did not
/// happen. Without `acted` (an answer that is not a list of
/// records), every named resource is recorded, as before.
#[allow(clippy::too_many_arguments)]
fn record_write(
  operation: Option<LogOperation>,
  method: WriteRequestMethod,
  client: &Client,
  ip: std::net::IpAddr,
  WriteTargets { mut targets, batch }: WriteTargets,
  recovered: Option<AuditTarget>,
  error: Option<&mogh_error::Error>,
  acted: Option<BatchActed>,
) {
  let Some(operation) = operation else {
    return;
  };
  match (batch, error, acted) {
    (Some(ids), Some(error), _) if error.status.is_client_error() => {
      if targets.len() > 1 {
        targets.clear();
      }
      targets.extend(recovered);
      audit::record_refused_batch(
        operation, method, client, ip, targets, ids, error,
      );
    }
    (Some(ids), None, Some(BatchActed { acted, refused })) => {
      let named = targets.len();
      let (mut done, left_out): (Vec<_>, Vec<_>) =
        targets.into_iter().partition(|target| {
          target.id.is_some_and(|id| acted.contains(&id))
        });
      let refused = left_out
        .iter()
        .filter(|target| {
          target.id.is_some_and(|id| refused.contains(&id))
        })
        .count();
      // The resources acted on as every write records them (none
      // acted on: no such record, unless a recovery key's device
      // needs one).
      done.extend(recovered);
      if !done.is_empty() {
        audit::record(operation, method, client, ip, done, None);
      }
      audit::record_left_out(
        operation, method, client, ip, left_out, refused, named, ids,
      );
    }
    _ => {
      targets.extend(recovered);
      audit::record(operation, method, client, ip, targets, error);
    }
  }
}

/// The resources a batch write's answer carries (the `id` of each
/// record of its list), decoded, and the answer rebuilt from the
/// buffered bytes (as [lift_created_id] does). None for an answer
/// that is not a list of records with ids: its records then name
/// every resource the request named, as before.
async fn lift_batch_ids(
  res: Response,
) -> (Response, Option<std::collections::HashSet<uuid::Uuid>>) {
  use axum::response::IntoResponse as _;
  #[derive(Deserialize)]
  struct Record {
    id: String,
  }
  let (parts, bytes) = match crate::api::buffer_response(res.0).await
  {
    Ok(buffered) => buffered,
    // Unreachable for in-memory bodies; the response cannot be
    // rebuilt without the bytes, so fail the request loudly.
    Err(e) => {
      error!("Failed to buffer batch response body: {e:?}");
      return (
        Response(
          (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to buffer batch response body",
          )
            .into_response(),
        ),
        None,
      );
    }
  };
  let acted = serde_json::from_slice::<Vec<Record>>(&bytes).ok().map(
    |records| {
      records
        .iter()
        .filter_map(|record| decode_any(&record.id))
        .map(uuid::Uuid::from_u128)
        .collect()
    },
  );
  (
    Response(axum::response::Response::from_parts(
      parts,
      axum::body::Body::from(bytes),
    )),
    acted,
  )
}

/// The writes an onboarding key or a recovery key may make at all:
/// an onboarding key its device's registration (CreateDevice), a
/// recovery key its device's recovery (RecoverDevice). 403 for
/// anything else; every other client passes (the handlers gate
/// them).
fn key_client_guard(
  client: &Client,
  request: &WriteRequest,
) -> mogh_error::Result<()> {
  match (client, request) {
    (Client::OnboardingKey(_), WriteRequest::CreateDevice(_))
    | (Client::RecoveryKey(..), WriteRequest::RecoverDevice(_)) => {
      Ok(())
    }
    _ => {
      client.not_onboarding_key()?;
      client.not_recovery_key()
    }
  }
}

/// Reads the created record's id out of a successful create
/// response — the top level `id`, or `created.id` for responses
/// nesting the record (CreateOnboardingKey) — and rebuilds the
/// response from the buffered bytes. Response bodies are
/// in-memory serialized json, so buffering is a copy, not a read.
async fn lift_created_id(
  res: Response,
) -> (Response, Option<uuid::Uuid>) {
  use axum::response::IntoResponse as _;
  let (parts, bytes) = match crate::api::buffer_response(res.0).await
  {
    Ok(buffered) => buffered,
    // Unreachable for in-memory bodies; the response cannot be
    // rebuilt without the bytes, so fail the request loudly.
    Err(e) => {
      error!("Failed to buffer create response body: {e:?}");
      return (
        Response(
          (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to buffer create response body",
          )
            .into_response(),
        ),
        None,
      );
    }
  };
  let id = serde_json::from_slice::<serde_json::Value>(&bytes)
    .ok()
    .and_then(|response| {
      let id = response
        .get("id")
        .or_else(|| response.get("created")?.get("id"))?
        .as_str()?;
      Some(uuid::Uuid::from_u128(decode_any(id)?))
    });
  (
    Response(axum::response::Response::from_parts(
      parts,
      axum::body::Body::from(bytes),
    )),
    id,
  )
}

#[cfg(test)]
mod tests {
  use axum::response::IntoResponse as _;
  use cicada_client::entities::typeid::encode;

  use super::*;

  /// Ids are the same resource whatever the case of their suffix
  /// (the prefix is part of the type and stays as it is); ids of
  /// another value, or that don't decode, are not.
  #[test]
  fn same_id_compares_decoded_ids() {
    use cicada_client::entities::user::UserId;
    let id =
      UserId::from_u128(0x0190_1234_5678_7abc_9def_0123_4567_89ab);
    let recased = UserId(format!(
      "user_{}",
      id.0["user_".len()..].to_uppercase()
    ));
    assert_ne!(id, recased);
    assert!(same_id(&id, &recased));
    assert!(same_id(&recased, &id));
    assert!(!same_id(&id, &UserId::from_u128(7)));
    // Undecodable: equal to itself only.
    let bad = UserId(String::from("user_not-an-id"));
    assert!(same_id(&bad, &bad.clone()));
    assert!(!same_id(&bad, &id));
  }

  /// A batch answer lists the requested rows as the request names
  /// them (ids compared decoded, an id named twice at its first
  /// place, an undecodable one by its string), then the rows taken
  /// along unnamed, in the order the write returned them.
  #[test]
  fn batch_answers_follow_the_request_order() {
    use cicada_client::entities::node::NodeId;
    // Values whose encoding holds letters, so re-casing changes it.
    let id = |n: u128| {
      NodeId::from_u128(0x0190_1234_5678_7abc_9def_0123_4567_8900 + n)
    };
    let recased = |id: &NodeId| {
      let (prefix, suffix) = id.0.rsplit_once('_').unwrap();
      NodeId(format!("{prefix}_{}", suffix.to_uppercase()))
    };
    let undecodable = NodeId(String::from("node_not-an-id"));
    let (a, b, folder) = (id(1), id(2), id(3));
    let (child_1, child_2) = (id(4), id(5));
    // As a delete returned them: database order, a purge's
    // descendants first.
    let mut rows = vec![
      child_2.clone(),
      a.clone(),
      undecodable.clone(),
      child_1.clone(),
      folder.clone(),
      b.clone(),
    ];
    let requested = [
      b.clone(),
      recased(&folder),
      undecodable.clone(),
      a.clone(),
      b.clone(),
    ];
    assert_ne!(recased(&folder).0, folder.0);
    in_request_order(&mut rows, &requested, |row| row);
    assert_eq!(
      rows.iter().map(|row| row.0.as_str()).collect::<Vec<_>>(),
      [b, folder, undecodable, a, child_2, child_1]
        .iter()
        .map(|id| id.0.as_str())
        .collect::<Vec<_>>()
    );
  }

  #[tokio::test]
  async fn lift_created_id_reads_flat_and_nested_ids() {
    // Top level id, and the body survives the round trip.
    let id = encode("sec", 42);
    let res = Response(
      Json(serde_json::json!({ "id": id, "name": "db-password" }))
        .into_response(),
    );
    let (res, created) = lift_created_id(res).await;
    assert_eq!(created, Some(uuid::Uuid::from_u128(42)));
    let bytes = axum::body::to_bytes(res.0.into_body(), usize::MAX)
      .await
      .unwrap();
    let body: serde_json::Value =
      serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body.get("name").unwrap(), "db-password");

    // Nested created.id (CreateOnboardingKey).
    let id = encode("obk", 7);
    let res = Response(
      Json(serde_json::json!({
        "private_key": "key",
        "created": { "id": id },
      }))
      .into_response(),
    );
    let (_, created) = lift_created_id(res).await;
    assert_eq!(created, Some(uuid::Uuid::from_u128(7)));

    // No id anywhere: nothing lifted.
    let res = Response(
      Json(serde_json::json!({ "ok": true })).into_response(),
    );
    let (_, created) = lift_created_id(res).await;
    assert_eq!(created, None);
  }
}
