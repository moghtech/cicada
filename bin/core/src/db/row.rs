//! Mapping from Postgres rows to the client entity types, and to
//! Core's own [records](crate::db::records).
//!
//! These live here (not as trait impls) because both sqlx's traits and
//! the entity types are foreign to this crate (the records follow
//! suit).

use chrono::{DateTime, Utc};
use std::str::FromStr as _;

use cicada_client::entities::typeid::ResourceId;
use cicada_client::entities::{
  EncryptedData, Iso8601Timestamp,
  api_key::{ApiKeyId, ApiKeyRecord},
  api_token::{ApiTokenId, ApiTokenRecord},
  capability::Capability,
  checkpoint::{CheckpointId, CheckpointListItem, CheckpointTarget},
  device::{DeviceId, DevicePublicKey, DeviceRecord},
  encryption_key::{EncryptionKeyId, EncryptionKeyRecord},
  environment::{
    ArchivedEnvironmentListItem, EnvironmentId, EnvironmentRecord,
  },
  external_login::{ExternalLoginId, ExternalLoginRecord},
  filesystem::{
    ArchivedFilesystemListItem, FilesystemId, FilesystemRecord,
  },
  hook_run::{HookRunId, HookRunRecord},
  log::{
    LogActor, LogEnvironment, LogId, LogRecord, LogTarget,
    actor_id_prefix,
  },
  login_provider::{LoginProviderId, LoginProviderRecord},
  node::{ArchivedNodeListItem, NodeId, NodeListItem},
  onboarding_key::{OnboardingKeyId, OnboardingKeyRecord},
  policy::{PolicyId, PolicyRecord, SCOPE_ALL},
  provider::{ProviderId, ProviderKind, ProviderRecord},
  recovery_key::{RecoveryKeyId, RecoveryKeyRecord},
  role::{RoleEntity, RoleId, builtin_role},
  secret::{SecretId, SecretListItem},
  secret_mapping::{SecretMappingId, SecretMappingRecord},
  signing_key::{SigningKeyId, SigningKeyRecord},
  user::{UserId, UserListItem, UserWorkload},
};
use mogh_auth_client::config::{
  ExternalLoginProvider, ExternalLoginProviderConfig,
  TokenExchangeConfig,
};
use mogh_error::anyhow::{Context as _, anyhow};
use sqlx::{Row as _, postgres::PgRow};
use uuid::Uuid;

use crate::db::{
  config::{Config as _, ProviderConfig},
  payload::payload_text,
  records::{CheckpointRecord, NodeRecord, SecretRecord, UserRecord},
};

/// Reads a UUID id column as its typed, TypeID formatted id.
pub(crate) fn get_id<T: ResourceId>(
  r: &PgRow,
  col: &str,
) -> sqlx::Result<T> {
  Ok(T::from_u128(r.try_get::<Uuid, _>(col)?.as_u128()))
}

pub fn get_opt_id<T: ResourceId>(
  r: &PgRow,
  col: &str,
) -> sqlx::Result<Option<T>> {
  Ok(
    r.try_get::<Option<Uuid>, _>(col)?
      .map(|id| T::from_u128(id.as_u128())),
  )
}

/// An enum stored as its name (the schema's `IN (...)` CHECKs keep
/// the column to the variants): `col` parsed as `T`.
fn get_enum<T>(r: &PgRow, col: &str) -> mogh_error::Result<T>
where
  T: std::str::FromStr,
  T::Err: std::error::Error + Send + Sync + 'static,
{
  parse_enum(&r.try_get::<String, _>(col)?)
}

/// [get_enum] for a value already read (eg. from a nullable
/// column). A name outside `T` is a corrupt row, so the error names
/// the type (`Invalid NodeKind in database`) rather than blaming the
/// request.
fn parse_enum<T>(value: &str) -> mogh_error::Result<T>
where
  T: std::str::FromStr,
  T::Err: std::error::Error + Send + Sync + 'static,
{
  Ok(value.parse().with_context(|| {
    let name = std::any::type_name::<T>();
    format!(
      "Invalid {} in database",
      name.rsplit("::").next().unwrap_or(name)
    )
  })?)
}

pub fn get_ts(
  r: &PgRow,
  col: &str,
) -> sqlx::Result<Iso8601Timestamp> {
  r.try_get::<DateTime<Utc>, _>(col)
}

fn get_opt_ts(
  r: &PgRow,
  col: &str,
) -> sqlx::Result<Option<Iso8601Timestamp>> {
  r.try_get::<Option<DateTime<Utc>>, _>(col)
}

/// The row's own `checkpoint_retention` (secrets, environments,
/// nodes, filesystems): null inherits. The schema keeps it in
/// `0..=MAX_CHECKPOINT_RETENTION`, so a value out of `u32` is a
/// corrupt row.
fn get_retention(r: &PgRow) -> mogh_error::Result<Option<u32>> {
  r.try_get::<Option<i32>, _>("checkpoint_retention")?
    .map(|value| {
      u32::try_from(value)
        .context("Invalid checkpoint_retention in database")
    })
    .transpose()
    .map_err(Into::into)
}

/// Read a four-column encrypted envelope stored as text by its
/// column prefix (`data` for the supporter key, `credential` for
/// inline credentials, `totp` for a user's TOTP secret), if set
/// (all-or-none enforced by CHECK constraints). The content rows
/// keep their ciphertext as bytes: see [opt_encrypted_data].
pub fn opt_envelope(
  r: &PgRow,
  prefix: &str,
) -> sqlx::Result<Option<EncryptedData>> {
  let Some(key) =
    r.try_get::<Option<String>, _>(format!("{prefix}_key").as_str())?
  else {
    return Ok(None);
  };
  Ok(Some(EncryptedData {
    key,
    key_nonce: r.try_get(format!("{prefix}_key_nonce").as_str())?,
    data: r.try_get(format!("{prefix}_data").as_str())?,
    data_nonce: r.try_get(format!("{prefix}_data_nonce").as_str())?,
  }))
}

/// Read a provider row's `encryption_key` column with its
/// `credential` envelope, both from the same row read: the key
/// rotations compare the key against the one they listed the row
/// under, so a credential rewritten since the listing is told
/// apart from one that fails to move.
pub fn keyed_credential(
  r: &PgRow,
) -> sqlx::Result<(Option<EncryptionKeyId>, Option<EncryptedData>)> {
  Ok((
    get_opt_id::<EncryptionKeyId>(r, "encryption_key")?,
    opt_envelope(r, "credential")?,
  ))
}

/// Read the encrypted data envelope of a content row (nodes,
/// secrets, checkpoints), if set: `data_data` holds the ciphertext
/// as bytes, read borrowed from the row and given back in the text
/// form ([payload_text]). The supporter key's envelope is text
/// throughout, see [opt_envelope].
fn opt_encrypted_data(
  r: &PgRow,
) -> mogh_error::Result<Option<EncryptedData>> {
  let Some(key) = r.try_get::<Option<String>, _>("data_key")? else {
    return Ok(None);
  };
  let data_nonce = r.try_get::<String, _>("data_data_nonce")?;
  let data =
    payload_text(r.try_get::<&[u8], _>("data_data")?, &data_nonce)?;
  Ok(Some(EncryptedData {
    key,
    key_nonce: r.try_get("data_key_nonce")?,
    data,
    data_nonce,
  }))
}

/// The workload identity rule a user belongs to, if any (both
/// columns are set or neither, by CHECK).
fn user_workload(r: &PgRow) -> sqlx::Result<Option<UserWorkload>> {
  let Some(issuer_id) =
    r.try_get::<Option<String>, _>("workload_issuer")?
  else {
    return Ok(None);
  };
  Ok(Some(UserWorkload {
    issuer_id,
    rule_id: r.try_get("workload_rule")?,
    last_subject: r.try_get("workload_subject")?,
  }))
}

pub fn user_record(r: &PgRow) -> mogh_error::Result<UserRecord> {
  Ok(UserRecord {
    id: get_id::<UserId>(r, "id")?,
    username: r.try_get("username")?,
    avatar: r.try_get("avatar")?,
    enabled: r.try_get("enabled")?,
    password: r.try_get("password")?,
    passkey: r.try_get::<Option<serde_json::Value>, _>("passkey")?,
    totp_encryption_key: get_opt_id::<EncryptionKeyId>(
      r,
      "totp_encryption_key",
    )?,
    totp_secret: opt_envelope(r, "totp")?,
    totp_recovery_codes: r.try_get("totp_recovery_codes")?,
    external_skip_2fa: r.try_get("external_skip_2fa")?,
    groups: r.try_get("groups")?,
    admin: r.try_get("admin")?,
    cidr_whitelist: r.try_get("cidr_whitelist")?,
    workload: user_workload(r)?,
    sessions_valid_after: r.try_get("sessions_valid_after")?,
    sessions_kept: r.try_get("sessions_kept")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

pub fn user_list_item(r: &PgRow) -> mogh_error::Result<UserListItem> {
  Ok(UserListItem {
    id: get_id::<UserId>(r, "id")?,
    username: r.try_get("username")?,
    avatar: r.try_get("avatar")?,
    enabled: r.try_get("enabled")?,
    groups: r.try_get("groups")?,
    admin: r.try_get("admin")?,
    cidr_whitelist: r.try_get("cidr_whitelist")?,
    workload: user_workload(r)?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

pub fn external_login_record(
  r: &PgRow,
) -> mogh_error::Result<ExternalLoginRecord> {
  Ok(ExternalLoginRecord {
    id: get_id::<ExternalLoginId>(r, "id")?,
    user: get_id::<UserId>(r, "user_id")?,
    provider_id: r.try_get("provider_id")?,
    kind: get_enum(r, "kind")?,
    external_id: r.try_get("external_id")?,
    groups: r.try_get("groups")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

/// The stored configuration of a login provider: the auth
/// server's kind tagged config json, its client secret blanked
/// (the secret rests in the credential envelope).
pub fn login_provider_config(
  r: &PgRow,
) -> mogh_error::Result<ExternalLoginProviderConfig> {
  let config = r.try_get::<serde_json::Value, _>("config")?;
  Ok(
    serde_json::from_value(config)
      .context("Invalid login provider config in database")?,
  )
}

/// The stored token exchange settings of a login provider.
pub fn login_provider_token_exchange(
  r: &PgRow,
) -> mogh_error::Result<TokenExchangeConfig> {
  let config = r.try_get::<serde_json::Value, _>("token_exchange")?;
  Ok(
    serde_json::from_value(config)
      .context("Invalid login provider token exchange in database")?,
  )
}

pub fn login_provider_record(
  r: &PgRow,
) -> mogh_error::Result<LoginProviderRecord> {
  login_provider_record_with(
    r,
    &login_provider_config(r)?,
    &login_provider_token_exchange(r)?,
  )
}

/// [login_provider_record] for a caller which parsed the row's
/// `config` / `token_exchange` json already (the auth layer keeps
/// them), so they are not parsed twice.
pub fn login_provider_record_with(
  r: &PgRow,
  config: &ExternalLoginProviderConfig,
  token_exchange: &TokenExchangeConfig,
) -> mogh_error::Result<LoginProviderRecord> {
  Ok(LoginProviderRecord {
    id: get_id::<LoginProviderId>(r, "id")?,
    provider_id: r.try_get("provider_id")?,
    name: r.try_get("name")?,
    slug: r.try_get("slug")?,
    kind: crate::auth::login_provider::login_kind(config.kind()),
    enabled: config.enabled(),
    registration_disabled: r.try_get("registration_disabled")?,
    token_exchange: token_exchange.clone(),
    // The stored configuration has the secret blanked (it lives in
    // the envelope); blanked again here, so a config with one put
    // back never reaches the record.
    config: Some({
      let mut config = config.clone();
      config.client_secret_mut().clear();
      config
    }),
    // As the auth server spells it for the provider (a stored one
    // is never under a reserved id, so it is the `/external/{slug}`
    // form; a row from before slugs keeps its auth id there).
    redirect_uri: {
      use mogh_auth_server::AuthImpl as _;
      let provider = ExternalLoginProvider {
        id: r.try_get("provider_id")?,
        name: r.try_get("name")?,
        slug: r.try_get("slug")?,
        registration_disabled: r.try_get("registration_disabled")?,
        token_exchange: token_exchange.clone(),
        config: config.clone(),
      };
      mogh_auth_server::provider::external::redirect_uri(
        crate::auth::CicadaAuthImpl.host(),
        crate::auth::CicadaAuthImpl.path(),
        &provider,
      )
    },
    // The secret envelope itself is never mapped onto the record:
    // it is write-only over the API, and read via
    // get_login_provider_credential when resolving.
    secret_set: r
      .try_get::<Option<String>, _>("credential_data")?
      .is_some(),
    encryption_key: get_opt_id::<EncryptionKeyId>(
      r,
      "encryption_key",
    )?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

/// An api key row as the api serves it: everything but the bcrypt
/// hash of its secret, which only the credential check reads
/// ([crate::db::query::api_key::find_hashed_api_key]).
pub fn api_key_record(r: &PgRow) -> mogh_error::Result<ApiKeyRecord> {
  Ok(ApiKeyRecord {
    id: get_id::<ApiKeyId>(r, "id")?,
    user: get_id::<UserId>(r, "user_id")?,
    name: r.try_get("name")?,
    key: r.try_get("key")?,
    enabled: r.try_get("enabled")?,
    expires_at: get_opt_ts(r, "expires_at")?,
    cidr_whitelist: r.try_get("cidr_whitelist")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

/// Needs the name of the key that made the token as `key_name` next
/// to the token columns (`db/query/api_token.rs` selects it).
pub fn api_token_record(
  r: &PgRow,
) -> mogh_error::Result<ApiTokenRecord> {
  Ok(ApiTokenRecord {
    id: get_id::<ApiTokenId>(r, "id")?,
    api_key: get_opt_id::<ApiKeyId>(r, "api_key_id")?,
    signing_key: get_opt_id::<SigningKeyId>(r, "signing_key_id")?,
    key_name: r.try_get("key_name")?,
    name: r.try_get("name")?,
    expires_at: get_ts(r, "expires_at")?,
    max_expires_at: get_ts(r, "max_expires_at")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

pub fn signing_key_record(
  r: &PgRow,
) -> mogh_error::Result<SigningKeyRecord> {
  Ok(SigningKeyRecord {
    id: get_id::<SigningKeyId>(r, "id")?,
    user: get_id::<UserId>(r, "user_id")?,
    name: r.try_get("name")?,
    public_key: r.try_get("public_key")?,
    post_quantum: r.try_get("post_quantum")?,
    enabled: r.try_get("enabled")?,
    expires_at: get_opt_ts(r, "expires_at")?,
    cidr_whitelist: r.try_get("cidr_whitelist")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

pub fn device_record(r: &PgRow) -> mogh_error::Result<DeviceRecord> {
  Ok(DeviceRecord {
    id: get_id::<DeviceId>(r, "id")?,
    name: r.try_get("name")?,
    // Aggregated from device_public_keys by every device select,
    // see `query::device::PUBLIC_KEYS_COL`.
    public_keys: r
      .try_get::<sqlx::types::Json<Vec<DevicePublicKey>>, _>(
        "public_keys",
      )?
      .0,
    key_max_age_secs: r.try_get::<i64, _>("key_max_age_secs")? as u64,
    delete_after_disconnect_secs: r
      .try_get::<i64, _>("delete_after_disconnect_secs")?
      as u64,
    enabled: r.try_get("enabled")?,
    groups: r.try_get("groups")?,
    // Live-connection state overlaid by the read api
    // (crate::ws::registry::overlay_connection).
    connected: false,
    periphery_version: None,
    agent: None,
    mounts: Vec::new(),
    last_seen_at: get_opt_ts(r, "last_seen_at")?,
    cidr_whitelist: r.try_get("cidr_whitelist")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

pub fn onboarding_key_record(
  r: &PgRow,
) -> mogh_error::Result<OnboardingKeyRecord> {
  Ok(OnboardingKeyRecord {
    id: get_id::<OnboardingKeyId>(r, "id")?,
    name: r.try_get("name")?,
    // NULL (a key bound to a trusted issuer rule) reads as empty.
    public_key: r
      .try_get::<Option<String>, _>("public_key")?
      .unwrap_or_default(),
    post_quantum: r.try_get("post_quantum")?,
    issuer_id: r
      .try_get::<Option<String>, _>("issuer_id")?
      .unwrap_or_default(),
    rule_id: r
      .try_get::<Option<String>, _>("rule_id")?
      .unwrap_or_default(),
    enabled: r.try_get("enabled")?,
    groups: r.try_get("groups")?,
    device_key_max_age_secs: r
      .try_get::<i64, _>("device_key_max_age_secs")?
      as u64,
    device_delete_after_disconnect_secs: r
      .try_get::<i64, _>("device_delete_after_disconnect_secs")?
      as u64,
    expires_at: get_opt_ts(r, "expires_at")?,
    cidr_whitelist: r.try_get("cidr_whitelist")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

pub fn recovery_key_record(
  r: &PgRow,
) -> mogh_error::Result<RecoveryKeyRecord> {
  Ok(RecoveryKeyRecord {
    id: get_id::<RecoveryKeyId>(r, "id")?,
    device: get_id::<DeviceId>(r, "device_id")?,
    public_key: r.try_get("public_key")?,
    post_quantum: r.try_get("post_quantum")?,
    expires_at: get_opt_ts(r, "expires_at")?,
    consumed_at: get_opt_ts(r, "consumed_at")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

pub fn encryption_key_record(
  r: &PgRow,
) -> mogh_error::Result<EncryptionKeyRecord> {
  Ok(EncryptionKeyRecord {
    id: get_id::<EncryptionKeyId>(r, "id")?,
    name: r.try_get("name")?,
    kind: get_enum(r, "kind")?,
    cipher: get_enum(r, "cipher")?,
    key: r.try_get("key")?,
    path: r.try_get("path")?,
    provider: get_opt_id::<ProviderId>(r, "provider")?,
    provider_name: r.try_get("provider_name")?,
    parts: r
      .try_get::<Vec<Uuid>, _>("parts")?
      .into_iter()
      .map(|id| EncryptionKeyId::from_u128(id.as_u128()))
      .collect(),
    part_names: r.try_get("part_names")?,
    key_id: r.try_get("key_id")?,
    verification: r.try_get("verification")?,
    verification_encrypted: r.try_get("verification_encrypted")?,
    verification_nonce: r.try_get("verification_nonce")?,
    default: r.try_get("is_default")?,
    app: r.try_get("is_app")?,
    kms: r.try_get("is_kms")?,
    archived: get_opt_ts(r, "archived")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

/// Maps a filesystems row selected with
/// `query::filesystem::record_cols` (`*` plus the derived
/// `provider_endpoint` / `provider_kind` / `unrotated_nodes`
/// columns). A row missing
/// them fails, so every select and RETURNING of the table has to
/// carry them: records then never differ by which query produced
/// them (the wire shape is the same for a write's read-back and
/// a Get).
pub fn filesystem_record(
  r: &PgRow,
) -> mogh_error::Result<FilesystemRecord> {
  let provider_endpoint =
    r.try_get::<Option<String>, _>("provider_endpoint")?;
  let provider_kind =
    r.try_get::<Option<String>, _>("provider_kind")?;
  let repo: Option<String> = r.try_get("repo")?;
  let link = match (&provider_endpoint, &repo) {
    (Some(endpoint), Some(repo))
      if provider_kind.as_deref() == Some("Cicada") =>
    {
      crate::filesystem_providers::cicada::link(endpoint, repo)
    }
    (Some(endpoint), Some(repo)) => {
      Some(crate::filesystem_providers::git::repo_url(endpoint, repo))
    }
    _ => None,
  };
  let unrotated_nodes =
    r.try_get::<i64, _>("unrotated_nodes")? as u64;
  Ok(FilesystemRecord {
    id: get_id::<FilesystemId>(r, "id")?,
    name: r.try_get("name")?,
    checkpointing: get_enum(r, "checkpointing")?,
    checkpoint_retention: get_retention(r)?,
    interpolation: get_enum(r, "interpolation")?,
    encryption_key: get_opt_id::<EncryptionKeyId>(
      r,
      "encryption_key",
    )?,
    encryption_key_name: r.try_get("encryption_key_name")?,
    unrotated_nodes,
    // Per client: the api layer fills it (FilesystemAccess::mark).
    capabilities: Vec::new(),
    provider: get_opt_id::<ProviderId>(r, "provider")?,
    provider_name: r.try_get("provider_name")?,
    repo,
    link,
    git_ref: r.try_get("git_ref")?,
    subpath: r.try_get("subpath")?,
    source_environments: r.try_get("source_environments")?,
    synced_commit: r.try_get("synced_commit")?,
    last_sync: get_opt_ts(r, "last_sync")?,
    last_error: r.try_get("last_error")?,
    archived: get_opt_ts(r, "archived")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

/// A [filesystem_record] with the node counts computed by the
/// archived filesystems query (`folders` / `files` columns).
pub fn archived_filesystem_list_item(
  r: &PgRow,
) -> mogh_error::Result<ArchivedFilesystemListItem> {
  Ok(ArchivedFilesystemListItem {
    filesystem: filesystem_record(r)?,
    folders: r.try_get::<i64, _>("folders")? as u64,
    files: r.try_get::<i64, _>("files")? as u64,
  })
}

/// Columns for [node_list_item] selects. Excludes the data envelope,
/// which can hold large file contents: list queries must not ship
/// it over the wire just to discard it (the old `OMIT data`).
pub const NODE_BASE_COLS: &str = "id, filesystem, inode, parent, \
  name, perm, kind, checkpointing, checkpoint_retention, \
  interpolation, encryption_key, synced_oid, size, archived, \
  created_at, updated_at";

/// The derived `encryption_key_name` column: the name of the key
/// `{table}.encryption_key` points at, null without one. Every
/// record of something encrypted under a key carries it, so a client
/// reading the record names the key without listing keys.
pub fn key_name_col(table: &str) -> String {
  format!(
    "(SELECT k.name FROM encryption_keys k \
    WHERE k.id = {table}.encryption_key) AS encryption_key_name"
  )
}

/// The derived `provider_name` column: the name of the provider
/// `{table}.{column}` points at, null without one, carried like
/// [key_name_col].
pub fn provider_name_col(table: &str, column: &str) -> String {
  format!(
    "(SELECT p.name FROM providers p \
    WHERE p.id = {table}.{column}) AS provider_name"
  )
}

/// [NODE_BASE_COLS] plus the node's `encryption_key_name` (see
/// [key_name_col]), for an unaliased `FROM nodes`.
pub const NODE_LIST_COLS: &str = "id, filesystem, inode, parent, \
  name, perm, kind, checkpointing, checkpoint_retention, \
  interpolation, encryption_key, synced_oid, size, archived, \
  created_at, updated_at, \
  (SELECT k.name FROM encryption_keys k \
  WHERE k.id = nodes.encryption_key) AS encryption_key_name";

/// `*` plus the node's `encryption_key_name`: the columns of an
/// unaliased `FROM nodes` select or `RETURNING` mapped by
/// [node_record].
pub const NODE_RECORD_COLS: &str = "*, (SELECT k.name \
  FROM encryption_keys k \
  WHERE k.id = nodes.encryption_key) AS encryption_key_name";

/// `*` plus the provider's `encryption_key_name`: the columns of an
/// unaliased `FROM providers` select or `RETURNING` mapped by
/// [provider_record].
pub const PROVIDER_RECORD_COLS: &str = "*, (SELECT k.name \
  FROM encryption_keys k \
  WHERE k.id = providers.encryption_key) AS encryption_key_name";

/// `*` plus the key's `provider_name`, and a Split key's `parts`
/// with their `part_names` (in position order, empty for every other
/// kind): the columns of an unaliased `FROM encryption_keys` select
/// or `RETURNING` mapped by [encryption_key_record]. A `RETURNING`
/// sees the shares as they were before its statement, so a write
/// replacing them does so ahead of the key row's own write.
pub const ENCRYPTION_KEY_RECORD_COLS: &str = "*, (SELECT p.name \
  FROM providers p \
  WHERE p.id = encryption_keys.provider) AS provider_name, \
  ARRAY(SELECT kp.encryption_key FROM encryption_key_parts kp \
    WHERE kp.split_key = encryption_keys.id \
    ORDER BY kp.position) AS parts, \
  ARRAY(SELECT pk.name FROM encryption_key_parts kp \
    JOIN encryption_keys pk ON pk.id = kp.encryption_key \
    WHERE kp.split_key = encryption_keys.id \
    ORDER BY kp.position) AS part_names";

/// `*` plus the checkpoint's `encryption_key_name`: the columns of
/// an unaliased `FROM checkpoints` select or `RETURNING` mapped by
/// [checkpoint_record].
pub const CHECKPOINT_RECORD_COLS: &str = "*, (SELECT k.name \
  FROM encryption_keys k \
  WHERE k.id = checkpoints.encryption_key) AS encryption_key_name";

pub fn node_list_item(r: &PgRow) -> mogh_error::Result<NodeListItem> {
  Ok(NodeListItem {
    id: get_id::<NodeId>(r, "id")?,
    filesystem: get_id::<FilesystemId>(r, "filesystem")?,
    inode: r.try_get::<i64, _>("inode")? as u64,
    parent: r.try_get::<i64, _>("parent")? as u64,
    name: r.try_get("name")?,
    perm: r
      .try_get::<Option<i32>, _>("perm")?
      .map(|perm| {
        u16::try_from(perm).with_context(|| {
          format!("Invalid node perm in database: {perm}")
        })
      })
      .transpose()?,
    kind: get_enum(r, "kind")?,
    checkpointing: get_enum(r, "checkpointing")?,
    checkpoint_retention: get_retention(r)?,
    interpolation: get_enum(r, "interpolation")?,
    encryption_key: get_opt_id::<EncryptionKeyId>(
      r,
      "encryption_key",
    )?,
    encryption_key_name: r.try_get("encryption_key_name")?,
    synced_oid: r.try_get("synced_oid")?,
    size: r.try_get::<i64, _>("size")? as u64,
    archived: get_opt_ts(r, "archived")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

/// A [node_list_item] with the archived descendant counts computed
/// by the archived nodes query (`folders` / `files` columns).
pub fn archived_node_list_item(
  r: &PgRow,
) -> mogh_error::Result<ArchivedNodeListItem> {
  Ok(ArchivedNodeListItem {
    node: node_list_item(r)?,
    filesystem_name: r.try_get("filesystem_name")?,
    // Filled by the listing from the roots' parent chains, see
    // `query::node::list_archived_nodes`.
    path: String::new(),
    parent_name: r.try_get::<Option<String>, _>("parent_name")?,
    folders: r.try_get::<i64, _>("folders")? as u64,
    files: r.try_get::<i64, _>("files")? as u64,
  })
}

pub fn node_record(r: &PgRow) -> mogh_error::Result<NodeRecord> {
  let item = node_list_item(r)?;
  Ok(NodeRecord {
    id: item.id,
    filesystem: item.filesystem,
    inode: item.inode,
    parent: item.parent,
    name: item.name,
    perm: item.perm,
    kind: item.kind,
    checkpointing: item.checkpointing,
    checkpoint_retention: item.checkpoint_retention,
    interpolation: item.interpolation,
    encryption_key: item.encryption_key,
    encryption_key_name: item.encryption_key_name,
    synced_oid: item.synced_oid,
    size: item.size,
    data: opt_encrypted_data(r)?,
    archived: item.archived,
    created_at: item.created_at,
    updated_at: item.updated_at,
  })
}

/// Maps an environments row selected with
/// `query::environment::record_cols` (`*` plus the derived
/// `unrotated_secrets` column, required: see [filesystem_record]).
pub fn environment_record(
  r: &PgRow,
) -> mogh_error::Result<EnvironmentRecord> {
  let unrotated_secrets = r.try_get::<i64, _>("unrotated_secrets")?;
  Ok(EnvironmentRecord {
    id: get_id::<EnvironmentId>(r, "id")?,
    name: r.try_get("name")?,
    parent: get_opt_id::<EnvironmentId>(r, "parent")?,
    path: r.try_get("path")?,
    description: r.try_get("description")?,
    checkpoint_retention: get_retention(r)?,
    encryption_key: get_opt_id::<EncryptionKeyId>(
      r,
      "encryption_key",
    )?,
    encryption_key_name: r.try_get("encryption_key_name")?,
    unrotated_secrets: unrotated_secrets as u64,
    // Filled in per client by the api layer.
    capabilities: Vec::new(),
    archived: get_opt_ts(r, "archived")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

/// An [environment_record] with the secret count computed by the
/// archived environments query (`secrets` column).
pub fn archived_environment_list_item(
  r: &PgRow,
) -> mogh_error::Result<ArchivedEnvironmentListItem> {
  Ok(ArchivedEnvironmentListItem {
    environment: environment_record(r)?,
    secrets: r.try_get::<i64, _>("secrets")? as u64,
  })
}

/// Columns for [secret_list_item] selects, excluding the
/// data envelope (the old `OMIT data`). `secrets.`-qualified
/// because `list_secrets` joins `environments e` to sort on the
/// environment name (SecretSortBy::Environment names the `e`
/// alias): a query using this list must select `FROM secrets`
/// unaliased, and one joining environments must alias them `e`.
/// Selects must add the derived `environment_name` column
/// (`query::secret::environment_name_col`, or the join's
/// `e.name AS environment_name`), which the mapper requires.
pub const SECRET_LIST_COLS: &str = "secrets.id, secrets.name, \
  secrets.environment, secrets.description, \
  secrets.checkpoint_retention, secrets.encryption_key, \
  secrets.archived, secrets.created_at, secrets.updated_at, \
  (SELECT k.name FROM encryption_keys k \
  WHERE k.id = secrets.encryption_key) AS encryption_key_name";

pub fn secret_list_item(
  r: &PgRow,
) -> mogh_error::Result<SecretListItem> {
  Ok(SecretListItem {
    id: get_id::<SecretId>(r, "id")?,
    name: r.try_get("name")?,
    environment: get_id::<EnvironmentId>(r, "environment")?,
    environment_name: r.try_get("environment_name")?,
    description: r.try_get("description")?,
    checkpoint_retention: get_retention(r)?,
    encryption_key: get_opt_id::<EncryptionKeyId>(
      r,
      "encryption_key",
    )?,
    encryption_key_name: r.try_get("encryption_key_name")?,
    archived: get_opt_ts(r, "archived")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
    mapped: false,
    mapping: None,
    mapping_name: None,
  })
}

/// A row of the secret listing with mapped names
/// (`query::secret::list_secrets_with_mapped`): a stored secret
/// ([secret_list_item]), or, where its `mapping` is set, a name the
/// mapping serves (no id, the mapping's timestamps).
pub fn listed_secret_item(
  r: &PgRow,
) -> mogh_error::Result<SecretListItem> {
  let Some(mapping) = get_opt_id::<SecretMappingId>(r, "mapping")?
  else {
    return secret_list_item(r);
  };
  Ok(SecretListItem {
    id: SecretId(String::new()),
    name: r.try_get("name")?,
    environment: get_id::<EnvironmentId>(r, "environment")?,
    environment_name: r.try_get("environment_name")?,
    description: String::new(),
    checkpoint_retention: None,
    encryption_key: None,
    encryption_key_name: None,
    archived: None,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
    mapped: true,
    mapping: Some(mapping),
    mapping_name: r.try_get("mapping_name")?,
  })
}

pub fn secret_record(r: &PgRow) -> mogh_error::Result<SecretRecord> {
  let item = secret_list_item(r)?;
  Ok(SecretRecord {
    id: item.id,
    name: item.name,
    environment: item.environment,
    environment_name: item.environment_name,
    description: item.description,
    checkpoint_retention: item.checkpoint_retention,
    encryption_key: item.encryption_key,
    encryption_key_name: item.encryption_key_name,
    data: opt_encrypted_data(r)?,
    archived: item.archived,
    created_at: item.created_at,
    updated_at: item.updated_at,
  })
}

pub fn provider_record(
  r: &PgRow,
) -> mogh_error::Result<ProviderRecord> {
  let kind: ProviderKind = get_enum(r, "kind")?;
  // The settings held in the `config` column.
  let config = ProviderConfig::read(r)?;
  Ok(ProviderRecord {
    id: get_id::<ProviderId>(r, "id")?,
    name: r.try_get("name")?,
    kind,
    serves: kind.serves().to_vec(),
    endpoint: r.try_get("endpoint")?,
    auth_endpoint: config.auth_endpoint,
    kms_id: config.kms_id,
    credential_id: config.credential_id,
    namespace: config.namespace,
    kv_mount: config.kv_mount,
    auth_mount: config.auth_mount,
    role: config.role,
    // The credential envelope itself is never mapped onto the
    // record: it is write-only over the API, and read with the key
    // it rests under when the provider is used
    // (crate::providers::resolve_key_credential).
    credential_set: r
      .try_get::<Option<String>, _>("credential_data")?
      .is_some(),
    encryption_key: get_opt_id::<EncryptionKeyId>(
      r,
      "encryption_key",
    )?,
    encryption_key_name: r.try_get("encryption_key_name")?,
    token_path: r.try_get("token_path")?,
    certificate_path: r.try_get("certificate_path")?,
    certificate_key_path: r.try_get("certificate_key_path")?,
    federation_idp: config.federation_idp,
    federation_protocol: config.federation_protocol,
    project_id: config.project_id,
    jwt_path: r.try_get("jwt_path")?,
    cache_ttl_secs: config.cache_ttl_secs,
    poll_interval_secs: r.try_get::<i64, _>("poll_interval_secs")?
      as u64,
    last_sync: get_opt_ts(r, "last_sync")?,
    archived: get_opt_ts(r, "archived")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

pub fn secret_mapping_record(
  r: &PgRow,
) -> mogh_error::Result<SecretMappingRecord> {
  Ok(SecretMappingRecord {
    id: get_id::<SecretMappingId>(r, "id")?,
    name: r.try_get("name")?,
    environment: get_id::<EnvironmentId>(r, "environment_id")?,
    // Required, see query::secret_mapping::environment_name_col.
    environment_name: r.try_get("environment_name")?,
    provider: get_id::<ProviderId>(r, "provider_id")?,
    // Required, see query::secret_mapping::derived_cols.
    provider_name: r.try_get("provider_name")?,
    position: r.try_get::<i64, _>("position")? as u64,
    mode: get_enum(r, "mode")?,
    path: r.try_get("path")?,
    field: r.try_get("field")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

fn checkpoint_target(
  r: &PgRow,
) -> mogh_error::Result<CheckpointTarget> {
  if let Some(node_id) = get_opt_id::<NodeId>(r, "node_id")? {
    return Ok(CheckpointTarget::Node(node_id));
  }
  if let Some(secret_id) = get_opt_id::<SecretId>(r, "secret_id")? {
    return Ok(CheckpointTarget::Secret(secret_id));
  }
  Err(anyhow!("Checkpoint row has no target set").into())
}

/// Columns for [checkpoint_list_item] selects, excluding the
/// data envelope (the old `OMIT data`).
pub const CHECKPOINT_LIST_COLS: &str = "id, node_id, secret_id, \
  name, description, encryption_key, created_at, updated_at, \
  (SELECT k.name FROM encryption_keys k \
  WHERE k.id = checkpoints.encryption_key) AS encryption_key_name";

pub fn checkpoint_list_item(
  r: &PgRow,
) -> mogh_error::Result<CheckpointListItem> {
  Ok(CheckpointListItem {
    id: get_id::<CheckpointId>(r, "id")?,
    target: checkpoint_target(r)?,
    name: r.try_get("name")?,
    description: r.try_get("description")?,
    encryption_key: get_id::<EncryptionKeyId>(r, "encryption_key")?,
    encryption_key_name: r.try_get("encryption_key_name")?,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

pub fn checkpoint_record(
  r: &PgRow,
) -> mogh_error::Result<CheckpointRecord> {
  let item = checkpoint_list_item(r)?;
  Ok(CheckpointRecord {
    id: item.id,
    target: item.target,
    name: item.name,
    description: item.description,
    encryption_key: item.encryption_key,
    encryption_key_name: item.encryption_key_name,
    data: opt_encrypted_data(r)?
      .context("Checkpoint row missing encrypted data")?,
    created_at: item.created_at,
    updated_at: item.updated_at,
  })
}

pub fn hook_run_record(
  r: &PgRow,
) -> mogh_error::Result<HookRunRecord> {
  Ok(HookRunRecord {
    id: get_id::<HookRunId>(r, "id")?,
    device: get_id::<DeviceId>(r, "device_id")?,
    hook: r.try_get("hook")?,
    action: r.try_get("action")?,
    trigger: get_enum(r, "trigger")?,
    mounts: r.try_get("mounts")?,
    mountpoints: r.try_get("mountpoints")?,
    environments: r.try_get("environments")?,
    attempt: r.try_get::<i32, _>("attempt")?.max(0) as u32,
    max_attempts: r.try_get::<i32, _>("max_attempts")?.max(0) as u32,
    duration_ms: r.try_get::<i64, _>("duration_ms")?.max(0) as u64,
    error: r.try_get("error")?,
    output: r.try_get("output")?,
    created_at: get_ts(r, "created_at")?,
  })
}

pub fn log_record(r: &PgRow) -> mogh_error::Result<LogRecord> {
  use cicada_client::entities::typeid::encode;
  let actor_kind = get_enum(r, "actor_type")?;
  let actor_id = encode(
    actor_id_prefix(actor_kind),
    r.try_get::<Uuid, _>("actor_id")?.as_u128(),
  );
  let target = r
    .try_get::<Option<String>, _>("target_type")?
    .map(|kind| {
      let kind = parse_enum::<
        cicada_client::entities::log::LogTargetKind,
      >(&kind)?;
      let id = r
        .try_get::<Option<Uuid>, _>("target_id")?
        .map(|id| encode(kind.id_prefix(), id.as_u128()));
      // The interpolated environments are stored as parallel id /
      // name arrays (NULL when the read interpolated nothing).
      let environment_ids = r
        .try_get::<Option<Vec<Option<Uuid>>>, _>(
          "target_environments",
        )?
        .unwrap_or_default();
      let environment_names = r
        .try_get::<Option<Vec<String>>, _>(
          "target_environment_names",
        )?
        .unwrap_or_default();
      if environment_ids.len() != environment_names.len() {
        return Err(
          anyhow!(
            "Log row target environment ids / names length mismatch"
          )
          .into(),
        );
      }
      let environments = environment_names
        .into_iter()
        .zip(environment_ids)
        .map(|(name, id)| LogEnvironment {
          id: id.map(|id| EnvironmentId::from_u128(id.as_u128())),
          name,
        })
        .collect();
      mogh_error::Result::Ok(LogTarget {
        kind,
        id,
        name: r.try_get("target_name")?,
        filesystem: get_opt_id::<FilesystemId>(
          r,
          "target_filesystem",
        )?,
        environments,
      })
    })
    .transpose()?;
  Ok(LogRecord {
    id: get_id::<LogId>(r, "id")?,
    operation: get_enum(r, "operation")?,
    method: r.try_get("method")?,
    actor: LogActor {
      kind: actor_kind,
      id: actor_id,
      name: r.try_get("actor_name")?,
    },
    ip: r.try_get::<std::net::IpAddr, _>("ip")?.to_string(),
    target,
    error: r.try_get("error")?,
    login_expires_at: get_opt_ts(r, "login_expires_at")?,
    count: r.try_get::<i64, _>("count")? as u64,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  })
}

/// Capabilities as stored, by `area:verb` name. A name the catalog
/// no longer has (renamed or dropped since the row was written)
/// grants nothing and is left out, with a warning once per name:
/// every request resolves its grants through these rows, so one
/// stale name must not fail them all.
fn stored_capabilities(names: &[String]) -> Vec<Capability> {
  static WARNED: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<String>>,
  > = std::sync::LazyLock::new(Default::default);
  names
    .iter()
    .filter_map(|name| match Capability::from_str(name) {
      Ok(capability) => Some(capability),
      Err(_) => {
        let first = WARNED
          .lock()
          .map(|mut warned| warned.insert(name.clone()))
          .unwrap_or(false);
        if first {
          tracing::warn!(
            "A policy or role stores the capability '{name}', which \
            Core does not know: it grants nothing. Edit the policy or \
            role to drop it"
          );
        }
        None
      }
    })
    .collect()
}

/// A role row with the policies granting it (`role_policies`, see
/// `query::role`). A built-in role kept at its definition shows the
/// roles its definition builds on.
pub fn role_entity(r: &PgRow) -> mogh_error::Result<RoleEntity> {
  let name = r.try_get::<String, _>("name")?;
  let builtin = r.try_get::<bool, _>("builtin")?;
  let auto_update = r.try_get::<bool, _>("auto_update")?;
  let includes = if builtin && auto_update {
    builtin_role(&name)
      .map(|role| {
        role.includes.iter().map(|r| r.to_string()).collect()
      })
      .unwrap_or_default()
  } else {
    Vec::new()
  };
  Ok(RoleEntity {
    id: get_id::<RoleId>(r, "id")?,
    description: r.try_get("description")?,
    capabilities: stored_capabilities(
      &r.try_get::<Vec<String>, _>("capabilities")?,
    ),
    policies: r
      .try_get::<Vec<Uuid>, _>("role_policies")?
      .into_iter()
      .map(|id| PolicyId::from_u128(id.as_u128()))
      .collect(),
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
    name,
    builtin,
    auto_update,
    includes,
  })
}

/// A policy scope: `["*"]` (with the names `["*"]`) when the
/// policy's `all` column is set, else the json-aggregated grant
/// column (`[id, name]` pairs, see `query::policy::record_cols`)
/// split into the record's parallel id / name vecs.
fn policy_scope<T: ResourceId>(
  r: &PgRow,
  all: &str,
  col: &str,
) -> mogh_error::Result<(Vec<String>, Vec<String>)> {
  if r.try_get::<bool, _>(all)? {
    let all = vec![SCOPE_ALL.to_string()];
    return Ok((all.clone(), all));
  }
  Ok(
    r.try_get::<sqlx::types::Json<Vec<(Uuid, String)>>, _>(col)?
      .0
      .into_iter()
      .map(|(id, name)| {
        (T::from_u128(id.as_u128()).id_str().to_string(), name)
      })
      .unzip(),
  )
}

/// [policy_scope] for the filesystems, whose rows may be path
/// entries: `<id>/<path>` named `<name>/<path>`, and with
/// [SUBTREE_SUFFIX] for everything below the folder at the path.
///
/// [SUBTREE_SUFFIX]: cicada_client::entities::policy::SUBTREE_SUFFIX
fn policy_filesystems(
  r: &PgRow,
) -> mogh_error::Result<(Vec<String>, Vec<String>)> {
  use cicada_client::entities::policy::SUBTREE_SUFFIX;
  if r.try_get::<bool, _>("all_filesystems")? {
    let all = vec![SCOPE_ALL.to_string()];
    return Ok((all.clone(), all));
  }
  Ok(
    r.try_get::<sqlx::types::Json<Vec<(Uuid, String, String, bool)>>, _>(
      "policy_filesystems",
    )?
    .0
    .into_iter()
    .map(|(id, name, path, descendants)| {
      let id = FilesystemId::from_u128(id.as_u128()).0;
      let suffix = match (path.is_empty(), descendants) {
        (true, _) => String::new(),
        (false, true) => format!("/{path}{SUBTREE_SUFFIX}"),
        (false, false) => format!("/{path}"),
      };
      (format!("{id}{suffix}"), format!("{name}{suffix}"))
    })
    .unzip(),
  )
}

/// [policy_scope] for the environments, whose rows may be subtree
/// entries: `<id>/*` named `<path>/*` ([SUBTREE_SUFFIX]).
///
/// [SUBTREE_SUFFIX]: cicada_client::entities::policy::SUBTREE_SUFFIX
fn policy_environments(
  r: &PgRow,
) -> mogh_error::Result<(Vec<String>, Vec<String>)> {
  use cicada_client::entities::policy::SUBTREE_SUFFIX;
  if r.try_get::<bool, _>("all_environments")? {
    let all = vec![SCOPE_ALL.to_string()];
    return Ok((all.clone(), all));
  }
  Ok(
    r.try_get::<sqlx::types::Json<Vec<(Uuid, String, bool)>>, _>(
      "policy_environments",
    )?
    .0
    .into_iter()
    .map(|(id, path, descendants)| {
      let id = EnvironmentId::from_u128(id.as_u128()).0;
      if descendants {
        (
          format!("{id}{SUBTREE_SUFFIX}"),
          format!("{path}{SUBTREE_SUFFIX}"),
        )
      } else {
        (id, path)
      }
    })
    .unzip(),
  )
}

/// The policy scopes live in join tables, aggregated into json
/// grant columns by every policy select (see
/// `query::policy::record_cols`). The capabilities are stored by
/// name: one the catalog no longer has grants nothing
/// ([stored_capabilities]).
pub fn policy_record(r: &PgRow) -> mogh_error::Result<PolicyRecord> {
  Ok(policy_record_and_roles(r)?.0)
}

/// [policy_record], with each of its roles' capabilities as the
/// role rows hold them now, index aligned with the record's `roles`:
/// where the policy's grants come from (see
/// `permission::Grants::sourced`).
pub fn policy_record_and_roles(
  r: &PgRow,
) -> mogh_error::Result<(PolicyRecord, Vec<Vec<Capability>>)> {
  let (filesystems, filesystem_names) = policy_filesystems(r)?;
  let (environments, environment_names) = policy_environments(r)?;
  let (encryption_keys, encryption_key_names) =
    policy_scope::<
      cicada_client::entities::encryption_key::EncryptionKeyId,
    >(r, "all_encryption_keys", "policy_encryption_keys")?;
  let (providers, provider_names) = policy_scope::<ProviderId>(
    r,
    "all_providers",
    "policy_providers",
  )?;
  let managed_groups =
    r.try_get::<Vec<String>, _>("managed_groups")?;
  let capabilities = stored_capabilities(
    &r.try_get::<Vec<String>, _>("capabilities")?,
  );
  // The granted roles, in the order the write gave them: a built-in
  // role as written by name, a custom one by id, each with its
  // capabilities as the row holds them now.
  let mut roles = Vec::new();
  let mut role_names = Vec::new();
  let mut each_role = Vec::new();
  for (id, name, builtin, held) in r
    .try_get::<sqlx::types::Json<Vec<(Uuid, String, bool, Vec<String>)>>, _>(
      "policy_roles",
    )?
    .0
  {
    roles.push(if builtin {
      name.clone()
    } else {
      RoleId::from_u128(id.as_u128()).0
    });
    role_names.push(name);
    each_role.push(stored_capabilities(&held));
  }
  let role_capabilities = each_role.concat();
  let effective_capabilities =
    crate::permission::effective_capabilities(
      &role_capabilities,
      &capabilities,
      &crate::permission::PolicyScopes {
        environments: &environments,
        filesystems: &filesystems,
        encryption_keys: &encryption_keys,
        providers: &providers,
        managed_groups: &managed_groups,
      },
    );
  let record = PolicyRecord {
    id: get_id::<PolicyId>(r, "id")?,
    name: r.try_get("name")?,
    enabled: r.try_get("enabled")?,
    groups: r.try_get("groups")?,
    role_names,
    roles,
    capabilities,
    effective_capabilities,
    filesystems,
    filesystem_names,
    environments,
    environment_names,
    encryption_keys,
    encryption_key_names,
    providers,
    provider_names,
    managed_groups,
    created_at: get_ts(r, "created_at")?,
    updated_at: get_ts(r, "updated_at")?,
  };
  Ok((record, each_role))
}

#[cfg(test)]
mod tests {
  use cicada_client::entities::{log::LogOperation, node::NodeKind};

  use super::parse_enum;

  /// A stored capability the catalog no longer has grants nothing:
  /// it is left out, the known ones kept.
  #[test]
  fn unknown_stored_capabilities_grant_nothing() {
    use cicada_client::entities::capability::Capability;
    assert_eq!(
      super::stored_capabilities(&[
        String::from("secret:read"),
        String::from("secret:peek"),
      ]),
      [Capability::SecretRead]
    );
  }

  /// A stored enum name parses to its variant; anything else is a
  /// corrupt row, reported with the type's bare name.
  #[test]
  fn enums_parse_by_name() {
    assert!(matches!(
      parse_enum::<NodeKind>("Folder").unwrap(),
      NodeKind::Folder
    ));
    assert_eq!(
      parse_enum::<LogOperation>("Login").unwrap(),
      LogOperation::Login
    );
    let error = parse_enum::<NodeKind>("Symlink").unwrap_err();
    assert_eq!(
      error.error.to_string(),
      "Invalid NodeKind in database"
    );
  }
}
