//! OpenAPI documentation for Core's Vault / OpenBao compatible
//! API, following the empty stub pattern of the [read](super::read)
//! / [write](super::write) apis: each endpoint is an empty fn
//! carrying a `#[utoipa::path]` annotation, gathered by [VaultApi]
//! and nested under `/vault/v1` by
//! [CicadaApi](crate::openapi::CicadaApi). Paths here are relative
//! to that prefix.
//!
//! These are documentation shapes only — the Vault dialect
//! (response envelopes, `{"errors": []}`) is served by Core for
//! Vault clients (`VAULT_ADDR=<core>/vault`), not by this crate's
//! typed request methods.

use serde::Serialize;
use utoipa::{OpenApi, ToSchema};

#[derive(OpenApi)]
#[openapi(paths(
  // SYS
  sys_health,
  sys_seal_status,
  sys_leader,
  sys_internal_ui_mounts,
  // AUTH
  approle_login,
  token_lookup_self,
  token_renew_self,
  token_revoke_self,
  // KV V2
  read_kv_secret,
  write_kv_secret,
  delete_kv_secret,
  read_kv_metadata,
  list_kv_environments,
  delete_kv_metadata,
  delete_kv_versions,
  undelete_kv_secret,
  destroy_kv_versions,
))]
pub struct CicadaVaultApi;

/// The tag grouping the Vault endpoints in the rendered docs.
const TAG: &str = "vault";

// ===========
// = SCHEMAS =
// ===========

/// The Vault response envelope wrapping every successful data
/// response.
#[derive(Serialize, ToSchema)]
pub struct VaultEnvelope {
  pub request_id: String,
  pub lease_id: String,
  pub renewable: bool,
  pub lease_duration: i64,
  /// The endpoint specific payload (null on auth responses).
  pub data: Option<serde_json::Value>,
  pub warnings: Option<Vec<String>>,
  /// Set on login / renew responses.
  pub auth: Option<VaultAuth>,
  pub mount_type: String,
}

/// The `auth` block of login / renew responses.
#[derive(Serialize, ToSchema)]
pub struct VaultAuth {
  /// The short lived `T_.._T` token, presented as `X-Vault-Token`
  /// on subsequent requests.
  pub client_token: String,
  pub policies: Vec<String>,
  /// Seconds until the token expires.
  pub lease_duration: i64,
  pub renewable: bool,
  /// The cicada user id behind the api key.
  pub entity_id: String,
  pub token_type: String,
  pub orphan: bool,
}

/// The Vault error dialect. KV 404s carry an empty array.
#[derive(Serialize, ToSchema)]
pub struct VaultErrors {
  pub errors: Vec<String>,
}

/// `POST data/<environment>/<name>` body.
#[derive(Serialize, ToSchema)]
pub struct KvWriteBody {
  /// Cicada secrets hold a single value: `{"value": ...}` (the
  /// canonical field) or any single entry map; non-string values
  /// are stored as compact JSON.
  pub data: serde_json::Value,
  pub options: Option<KvWriteOptions>,
}

#[derive(Serialize, ToSchema)]
pub struct KvWriteOptions {
  /// Check-and-set: the write only applies when this equals the
  /// secret's current version (0 for "must not exist yet").
  pub cas: Option<i64>,
}

/// AppRole login body: a cicada api key as the role.
#[derive(Serialize, ToSchema)]
pub struct ApproleLoginBody {
  /// The cicada api key (`K_.._K`).
  pub role_id: String,
  /// The api key secret (`S_.._S`).
  pub secret_id: String,
}

/// Version list body for delete / undelete / destroy. The Vault
/// CLI sends the numbers as strings; both are accepted.
#[derive(Serialize, ToSchema)]
pub struct KvVersionsBody {
  pub versions: Vec<i64>,
}

/// `token/renew-self` body.
#[derive(Serialize, ToSchema)]
pub struct RenewSelfBody {
  /// Seconds, or a Go style duration string ("90m"). Defaults to
  /// 1 hour; the result never passes the token's hard cap.
  pub increment: Option<String>,
}

// =======
// = SYS =
// =======

#[utoipa::path(
  get,
  path = "/sys/health",
  tag = TAG,
  description = "Server health in the Vault dialect. Unauthenticated, for load balancer checks and `vault status`.",
  responses(
    (status = 200, description = "Initialized and unsealed", body = serde_json::Value),
  ),
)]
pub fn sys_health() {}

#[utoipa::path(
  get,
  path = "/sys/seal-status",
  tag = TAG,
  description = "Seal status in the Vault dialect. Cicada always reports unsealed. Unauthenticated.",
  responses(
    (status = 200, description = "The seal status", body = serde_json::Value),
  ),
)]
pub fn sys_seal_status() {}

#[utoipa::path(
  get,
  path = "/sys/leader",
  tag = TAG,
  description = "HA leader status, probed by `vault status`. Cicada reports HA disabled. Unauthenticated.",
  responses(
    (status = 200, description = "The leader status", body = serde_json::Value),
  ),
)]
pub fn sys_leader() {}

#[utoipa::path(
  get,
  path = "/sys/internal/ui/mounts/{path}",
  tag = TAG,
  description = "Mount discovery: `vault kv` subcommands call this to learn the mount is KV v2 before building `data/` / `metadata/` paths. Only the virtual `secret` mount exists.",
  params(
    ("path" = String, Path, description = "The KV location being probed, starting with the mount (`secret/...`)"),
    ("X-Vault-Token" = String, Header, description = "AppRole token, or api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 200, description = "The mount: `type` kv, `options.version` \"2\"", body = VaultEnvelope),
    (status = 403, description = "Not the `secret` mount", body = VaultErrors),
  ),
)]
pub fn sys_internal_ui_mounts() {}

// ========
// = AUTH =
// ========

#[utoipa::path(
  post,
  path = "/auth/approle/login",
  tag = TAG,
  description = "Exchange a cicada api key (`role_id` = key, `secret_id` = secret) for a short lived, renewable, revocable token — the lease model AppRole capable clients (Vault Agent, External Secrets Operator, another cicada) expect. The durable key only travels here; everything else presents the expiring token.",
  request_body(content = ApproleLoginBody),
  responses(
    (status = 200, description = "The leased token in `auth.client_token`", body = VaultEnvelope),
    (status = 400, description = "Invalid role or secret id", body = VaultErrors),
  ),
)]
pub fn approle_login() {}

#[utoipa::path(
  get,
  path = "/auth/token/lookup-self",
  tag = TAG,
  description = "The presented token's properties. Leased tokens report their real ttl / expire time; static api key credentials report a non-expiring token. Used by clients to validate credentials on startup.",
  params(
    ("X-Vault-Token" = String, Header, description = "AppRole token, or api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 200, description = "The token properties", body = VaultEnvelope),
    (status = 403, description = "Invalid credentials", body = VaultErrors),
  ),
)]
pub fn token_lookup_self() {}

#[utoipa::path(
  post,
  path = "/auth/token/renew-self",
  tag = TAG,
  description = "Extend the presented token's lease (default 1 hour when no increment given), capped at its hard max — after which the client re-authenticates through AppRole login. Static api key credentials have no lease and are refused.",
  request_body(content = RenewSelfBody),
  params(
    ("X-Vault-Token" = String, Header, description = "The AppRole token to renew"),
  ),
  responses(
    (status = 200, description = "The extended lease in `auth.lease_duration`", body = VaultEnvelope),
    (status = 400, description = "Not a renewable (leased) token", body = VaultErrors),
  ),
)]
pub fn token_renew_self() {}

#[utoipa::path(
  post,
  path = "/auth/token/revoke-self",
  tag = TAG,
  description = "Revoke the presented token: it stops authenticating immediately.",
  params(
    ("X-Vault-Token" = String, Header, description = "The AppRole token to revoke"),
  ),
  responses(
    (status = 204, description = "Revoked"),
    (status = 400, description = "Not a leased token", body = VaultErrors),
  ),
)]
pub fn token_revoke_self() {}

// =========
// = KV V2 =
// =========

#[utoipa::path(
  get,
  path = "/secret/data/{path}",
  tag = TAG,
  description = "Read a secret. `<environment>/<name>` returns the secret's value under the `value` field; `<environment>` alone is the read only Map mode view — every secret in the environment as one name -> value map. Old versions of archived (soft deleted) secrets stay readable.",
  params(
    ("path" = String, Path, description = "`<environment>` or `<environment>/<name>` (the name may contain `/`)"),
    ("version" = Option<i32>, Query, description = "Read this version of the secret's checkpoint chain instead of the current value"),
    ("X-Vault-Token" = String, Header, description = "AppRole token, or api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 200, description = "`data.data` holds the value(s), `data.metadata` the version", body = VaultEnvelope),
    (status = 403, description = "Environment not granted by policy", body = VaultErrors),
    (status = 404, description = "No secret at the path (empty `errors`)", body = VaultErrors),
  ),
)]
pub fn read_kv_secret() {}

#[utoipa::path(
  post,
  path = "/secret/data/{path}",
  tag = TAG,
  description = "Create or update the secret at `<environment>/<name>` (PUT and PATCH are also accepted). The environment must already exist (it carries the encryption key; create it over the native api first). Every write appends a checkpoint, becoming the next version. The environment map path is read only.",
  request_body(content = KvWriteBody),
  params(
    ("path" = String, Path, description = "`<environment>/<name>`"),
    ("X-Vault-Token" = String, Header, description = "AppRole token, or api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 200, description = "The created version's metadata", body = VaultEnvelope),
    (status = 400, description = "Bad payload, or check-and-set mismatch", body = VaultErrors),
    (status = 403, description = "Environment write not granted by policy", body = VaultErrors),
  ),
)]
pub fn write_kv_secret() {}

#[utoipa::path(
  delete,
  path = "/secret/data/{path}",
  tag = TAG,
  description = "Soft delete: archives the secret (cicada archive-before-delete). Old versions stay readable and `undelete/` restores it.",
  params(
    ("path" = String, Path, description = "`<environment>/<name>`"),
    ("X-Vault-Token" = String, Header, description = "AppRole token, or api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 204, description = "Archived"),
    (status = 404, description = "No active secret at the path", body = VaultErrors),
  ),
)]
pub fn delete_kv_secret() {}

#[utoipa::path(
  get,
  path = "/secret/metadata/{path}",
  tag = TAG,
  description = "Secret metadata: the full version map of the checkpoint chain (`?list=true`, or the LIST method, instead lists the names under the path, folded at `/` like Vault folders).",
  params(
    ("path" = String, Path, description = "`<environment>/<name>` (or `<environment>` for LIST)"),
    ("list" = Option<bool>, Query, description = "`true` lists child names instead of reading metadata"),
    ("X-Vault-Token" = String, Header, description = "AppRole token, or api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 200, description = "`data.versions`, `data.current_version` — or `data.keys` for LIST", body = VaultEnvelope),
    (status = 404, description = "Nothing at the path (empty `errors`)", body = VaultErrors),
  ),
)]
pub fn read_kv_metadata() {}

#[utoipa::path(
  get,
  path = "/secret/metadata",
  tag = TAG,
  description = "LIST on the mount root (`?list=true` or the LIST method): the environments, as folders, the client can read.",
  params(
    ("list" = Option<bool>, Query, description = "Must be `true` (or use the LIST method)"),
    ("X-Vault-Token" = String, Header, description = "AppRole token, or api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 200, description = "`data.keys` holds `<environment>/` entries", body = VaultEnvelope),
    (status = 404, description = "No readable environments (empty `errors`)", body = VaultErrors),
  ),
)]
pub fn list_kv_environments() {}

#[utoipa::path(
  delete,
  path = "/secret/metadata/{path}",
  tag = TAG,
  description = "Full removal, honoring cicada's two stage delete: archives an active secret, permanently removes an already archived one (with its version history) — so completing the removal takes a second call.",
  params(
    ("path" = String, Path, description = "`<environment>/<name>`"),
    ("X-Vault-Token" = String, Header, description = "AppRole token, or api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 204, description = "Archived, or permanently removed"),
    (status = 404, description = "Nothing at the path", body = VaultErrors),
  ),
)]
pub fn delete_kv_metadata() {}

#[utoipa::path(
  post,
  path = "/secret/delete/{path}",
  tag = TAG,
  description = "Soft delete specific versions. Cicada archives the whole secret, so only the current version can be targeted; use `destroy/` for old versions.",
  request_body(content = KvVersionsBody),
  params(
    ("path" = String, Path, description = "`<environment>/<name>`"),
    ("X-Vault-Token" = String, Header, description = "AppRole token, or api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 204, description = "Archived"),
    (status = 400, description = "A non-current version was targeted", body = VaultErrors),
  ),
)]
pub fn delete_kv_versions() {}

#[utoipa::path(
  post,
  path = "/secret/undelete/{path}",
  tag = TAG,
  description = "Restore the archived secret with its version history intact. If an active secret took the name in the meantime, the restore renames with a ` (restored)` suffix, reported as a warning.",
  request_body(content = KvVersionsBody),
  params(
    ("path" = String, Path, description = "`<environment>/<name>`"),
    ("X-Vault-Token" = String, Header, description = "AppRole token, or api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 204, description = "Restored"),
    (status = 200, description = "Restored under a ` (restored)` name, see `warnings`", body = VaultEnvelope),
    (status = 404, description = "No archived secret at the path", body = VaultErrors),
  ),
)]
pub fn undelete_kv_secret() {}

#[utoipa::path(
  post,
  path = "/secret/destroy/{path}",
  tag = TAG,
  description = "Permanently remove the given versions (deletes the checkpoints). The current version is refused — its value lives on the secret itself; delete the secret instead.",
  request_body(content = KvVersionsBody),
  params(
    ("path" = String, Path, description = "`<environment>/<name>`"),
    ("X-Vault-Token" = String, Header, description = "AppRole token, or api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 204, description = "Versions destroyed"),
    (status = 400, description = "The current version was targeted", body = VaultErrors),
  ),
)]
pub fn destroy_kv_versions() {}
