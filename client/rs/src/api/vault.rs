//! OpenAPI documentation for Core's Vault / OpenBao compatible
//! API, following the empty stub pattern of the
//! [read](mod@crate::api::read) / [write](mod@crate::api::write)
//! apis: each endpoint is an empty fn carrying a
//! `#[utoipa::path]` annotation, gathered by
//! [CicadaVaultApi](crate::api::vault::CicadaVaultApi) and
//! nested under `/vault/v1` by
//! [CicadaApi](crate::openapi::CicadaApi). Paths here are
//! relative to that prefix.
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
  jwt_login,
  kubernetes_login,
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
  /// The token presented as `X-Vault-Token` on subsequent
  /// requests: the short lived `T_.._T` token of an AppRole login,
  /// or the Cicada session token of a JWT login.
  pub client_token: String,
  pub policies: Vec<String>,
  /// Seconds until the token expires.
  pub lease_duration: i64,
  pub renewable: bool,
  /// The cicada user id behind the token: the api key's user, or
  /// the session's.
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

/// JWT login body: a platform or provider token to exchange.
#[derive(Serialize, ToSchema)]
pub struct JwtLoginBody {
  /// The token of a trusted issuer (a CI job's or Kubernetes
  /// service account's platform token) or of a login provider with
  /// token exchange enabled (a user's ID token).
  pub jwt: String,
  /// Optional: the workload identity rule, or for a user's token
  /// the login provider, to log in through (by name or id). Given,
  /// that one alone is evaluated; omitted, the rules and providers
  /// are matched from the token itself.
  pub role: Option<String>,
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
    ("X-Vault-Token" = String, Header, description = "An AppRole login token, a Cicada session token (from a JWT login, `POST /auth/token` or the UI), or an api key as `<key>:<secret>`"),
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
    (status = 429, description = "Too many failed attempts from this ip", body = VaultErrors),
    (status = 500, description = "Core's own failure (its database, say), answered as itself: no verdict on the role, whose causes stay out of the answer", body = VaultErrors),
  ),
)]
pub fn approle_login() {}

#[utoipa::path(
  post,
  path = "/auth/jwt/login",
  tag = TAG,
  description = "Vault's JWT auth method: exchange the token of a trusted issuer (workload identity: a CI job, a Kubernetes service account) or of a login provider with token exchange for a Cicada session token, returned in `auth.client_token` and presented as `X-Vault-Token`. The RFC 8693 exchange of `POST /auth/token`, in the Vault dialect (PUT is also accepted). The session token is neither renewable nor revocable, a batch token (`token_type: batch` here, `type: batch` in `lookup-self`, so clients that revoke their token after use leave it alone): it lives for the rule's (or the session's) ttl, reported as `lease_duration`, and a workload exchanges its next platform token when it needs a new one.",
  request_body(content = JwtLoginBody),
  responses(
    (status = 200, description = "The session token in `auth.client_token`", body = VaultEnvelope),
    (status = 400, description = "Invalid token, or a role the token does not qualify for", body = VaultErrors),
    (status = 429, description = "Too many failed attempts from this ip", body = VaultErrors),
    (status = 503, description = "The issuer cannot be reached (its keys, or the cluster asked for a token review)", body = VaultErrors),
  ),
)]
pub fn jwt_login() {}

#[utoipa::path(
  post,
  path = "/auth/kubernetes/login",
  tag = TAG,
  description = "Vault clients built for Kubernetes (External Secrets Operator's `kubernetes` auth, Vault Agent's and the Vault CSI provider's `kubernetes` auto-auth) post a pod's service account token to this path, Vault's Kubernetes auth method. Cicada answers it with the JWT login (`/auth/jwt/login`): the same `{jwt, role}` body, the same envelope. The trusted issuer of the cluster verifies the token, by its keys or (a token review issuer) by the cluster's TokenReview API, as `POST /auth/token` does. The session token stays valid for the rule's ttl; `role` names the issuer's rule. PUT is also accepted.",
  request_body(content = JwtLoginBody),
  responses(
    (status = 200, description = "The session token in `auth.client_token`", body = VaultEnvelope),
    (status = 400, description = "Invalid token, or a role the token does not qualify for", body = VaultErrors),
    (status = 429, description = "Too many failed attempts from this ip", body = VaultErrors),
    (status = 503, description = "The issuer cannot be reached (its keys, or the cluster asked for a token review)", body = VaultErrors),
  ),
)]
pub fn kubernetes_login() {}

#[utoipa::path(
  get,
  path = "/auth/token/lookup-self",
  tag = TAG,
  description = "The presented token's properties. Leased tokens and session tokens report their real ttl / expire time; static api key credentials report a non-expiring token. A session token is a `batch` token (neither renewable nor revocable), the others `service` tokens. Used by clients to validate credentials on startup.",
  params(
    ("X-Vault-Token" = String, Header, description = "An AppRole login token, a Cicada session token (from a JWT login, `POST /auth/token` or the UI), or an api key as `<key>:<secret>`"),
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
  description = "Extend the presented token's lease (default 1 hour when no increment given), capped at its hard max — after which the client re-authenticates through AppRole login. Static api key credentials have no lease and are refused, and so are session tokens (JWT login), which live for their ttl.",
  request_body(content = RenewSelfBody),
  params(
    ("X-Vault-Token" = String, Header, description = "The AppRole token to renew"),
  ),
  responses(
    (status = 200, description = "The extended lease in `auth.lease_duration`", body = VaultEnvelope),
    (status = 400, description = "Not a renewable (leased) token: static api key credentials, or a session token", body = VaultErrors),
  ),
)]
pub fn token_renew_self() {}

#[utoipa::path(
  post,
  path = "/auth/token/revoke-self",
  tag = TAG,
  description = "Revoke the presented AppRole token: it stops authenticating immediately. Static api key credentials and session tokens (JWT login) have no lease to revoke and are refused.",
  params(
    ("X-Vault-Token" = String, Header, description = "The AppRole token to revoke"),
  ),
  responses(
    (status = 204, description = "Revoked"),
    (status = 400, description = "Not a leased token: static api key credentials, or a session token", body = VaultErrors),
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
  description = "Read a secret. `<environment>` is the environment's path (`app/prod`), and reads see its effective secrets as its env file resolves them: `<environment>/<name>` returns the value under the `value` field — the environment's own secret, else the value one of its secret mappings resolves (served as one version, a number derived from the mapping's remote state), else the nearest ancestor's the same way; `<environment>` alone is the read only Map mode view — every secret the environment sees, its mappings' values and its ancestors' included, as one name -> value map. Old versions of archived (soft deleted) secrets stay readable to admins, everyone else gets the 404 of a missing secret. A soft deleted or destroyed version answers 404 with its metadata (`deletion_time` set, or `destroyed: true`) and `data` null, as on Vault.",
  params(
    ("path" = String, Path, description = "`<environment>` or `<environment>/<name>`: the longest leading part that is an environment's path (`app/prod`) the client can read is the environment, the rest the name (which may contain `/`)"),
    ("version" = Option<i32>, Query, description = "Read this version of the secret's checkpoint chain instead of the current value. Versions past the checkpoint retention are gone, and an inherited secret's older versions need secret:read on the environment holding it"),
    ("X-Vault-Token" = String, Header, description = "An AppRole login token, a Cicada session token (from a JWT login, `POST /auth/token` or the UI), or an api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 200, description = "`data.data` holds the value(s), `data.metadata` the version", body = VaultEnvelope),
    (status = 400, description = "A path over 4096 bytes, a name with surrounding whitespace, or an unparseable `version`", body = VaultErrors),
    (status = 403, description = "Needs secret:read on the environment", body = VaultErrors),
    (status = 404, description = "No secret at the path, an archived secret's version to a non-admin, a version past the checkpoint retention, or an inherited secret's older version to a client without secret:read on the environment holding it (each with empty `errors`); or a deleted / destroyed version (its metadata, `data` null)", body = VaultErrors),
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
    ("X-Vault-Token" = String, Header, description = "An AppRole login token, a Cicada session token (from a JWT login, `POST /auth/token` or the UI), or an api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 200, description = "The created version's metadata", body = VaultEnvelope),
    (status = 400, description = "Bad payload, check-and-set mismatch, a path over 4096 bytes, or a name with surrounding whitespace", body = VaultErrors),
    (status = 403, description = "Needs secret:create (a new secret) or secret:update on the environment", body = VaultErrors),
  ),
)]
pub fn write_kv_secret() {}

#[utoipa::path(
  delete,
  path = "/secret/data/{path}",
  tag = TAG,
  description = "Soft delete: archives the secret (cicada archive-before-delete). Old versions stay readable to admins and `undelete/` restores it.",
  params(
    ("path" = String, Path, description = "`<environment>/<name>`"),
    ("X-Vault-Token" = String, Header, description = "An AppRole login token, a Cicada session token (from a JWT login, `POST /auth/token` or the UI), or an api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 204, description = "Archived"),
    (status = 400, description = "A path over 4096 bytes, or a name with surrounding whitespace", body = VaultErrors),
    (status = 403, description = "Needs secret:delete on the environment", body = VaultErrors),
    (status = 404, description = "No active secret at the path", body = VaultErrors),
  ),
)]
pub fn delete_kv_secret() {}

#[utoipa::path(
  get,
  path = "/secret/metadata/{path}",
  tag = TAG,
  description = "Secret metadata: the versions of the checkpoint chain the checkpoint retention keeps, destroyed ones included (`destroyed: true`), with `max_versions` the retention the secret's next write applies (0 keeps every version; read only here, set over the native api). A secret the path inherits from an ancestor shows its current version alone to a client without secret:list on the environment holding it. A value a secret mapping resolves reports one version, a number derived from its mapping's remote state, and `<environment>` alone the environment's own, derived from its fingerprint. `?list=true`, or the LIST method, instead lists what is under the path: the environment's child environments the client can read, as folders, and its own secret names and the names its secret mappings hold, folded at `/` like Vault folders (inherited names are not listed). An environment the client cannot read lists only the folders leading down to the environments it is granted beneath it.",
  params(
    ("path" = String, Path, description = "`<environment>/<name>` (or `<environment>` for LIST)"),
    ("list" = Option<bool>, Query, description = "`true` lists child names instead of reading metadata"),
    ("X-Vault-Token" = String, Header, description = "An AppRole login token, a Cicada session token (from a JWT login, `POST /auth/token` or the UI), or an api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 200, description = "`data.versions`, `data.current_version`, `data.max_versions` — or `data.keys` for LIST", body = VaultEnvelope),
    (status = 400, description = "A path over 4096 bytes, a name with surrounding whitespace (but for LIST), or an unparseable query", body = VaultErrors),
    (status = 403, description = "Needs secret:list on the environment (for LIST: or on one below it)", body = VaultErrors),
    (status = 404, description = "Nothing at the path, or an archived secret's metadata to a non-admin (empty `errors`)", body = VaultErrors),
  ),
)]
pub fn read_kv_metadata() {}

#[utoipa::path(
  get,
  path = "/secret/metadata",
  tag = TAG,
  description = "LIST on the mount root (`?list=true` or the LIST method): the root environments, as folders, the client can read or has a granted environment beneath.",
  params(
    ("list" = Option<bool>, Query, description = "Must be `true` (or use the LIST method)"),
    ("X-Vault-Token" = String, Header, description = "An AppRole login token, a Cicada session token (from a JWT login, `POST /auth/token` or the UI), or an api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 200, description = "`data.keys` holds `<root environment>/` entries", body = VaultEnvelope),
    (status = 400, description = "An unparseable query", body = VaultErrors),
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
    ("X-Vault-Token" = String, Header, description = "An AppRole login token, a Cicada session token (from a JWT login, `POST /auth/token` or the UI), or an api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 204, description = "Archived, or permanently removed"),
    (status = 400, description = "A path over 4096 bytes, or a name with surrounding whitespace", body = VaultErrors),
    (status = 403, description = "Needs secret:delete on the environment, and secret:purge to remove an archived secret", body = VaultErrors),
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
    ("X-Vault-Token" = String, Header, description = "An AppRole login token, a Cicada session token (from a JWT login, `POST /auth/token` or the UI), or an api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 204, description = "Archived"),
    (status = 400, description = "A non-current version was targeted, a path over 4096 bytes, or a name with surrounding whitespace", body = VaultErrors),
    (status = 403, description = "Needs secret:delete on the environment", body = VaultErrors),
    (status = 404, description = "No active secret at the path", body = VaultErrors),
  ),
)]
pub fn delete_kv_versions() {}

#[utoipa::path(
  post,
  path = "/secret/undelete/{path}",
  tag = TAG,
  description = "Restore the archived secret with its version history intact (destroyed versions stay destroyed). If an active secret took the name in the meantime, the restore renames with a ` (restored)` suffix, reported as a warning.",
  request_body(content = KvVersionsBody),
  params(
    ("path" = String, Path, description = "`<environment>/<name>`"),
    ("X-Vault-Token" = String, Header, description = "An AppRole login token, a Cicada session token (from a JWT login, `POST /auth/token` or the UI), or an api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 204, description = "Restored"),
    (status = 200, description = "Restored under a ` (restored)` name, see `warnings`", body = VaultEnvelope),
    (status = 400, description = "A path over 4096 bytes, or a name with surrounding whitespace", body = VaultErrors),
    (status = 403, description = "Needs secret:restore on the environment", body = VaultErrors),
    (status = 404, description = "No archived secret at the path", body = VaultErrors),
  ),
)]
pub fn undelete_kv_secret() {}

#[utoipa::path(
  post,
  path = "/secret/destroy/{path}",
  tag = TAG,
  description = "Permanently erase the given versions' data, as on Vault: each version stays in the metadata with `destroyed: true` (its checkpoint kept as a tombstone), and reading it back answers 404 with its metadata. Versions already destroyed, or not in the chain, are skipped. The current version is refused — its value lives on the secret itself; delete the secret instead. An archived (soft deleted) secret is refused too, where Vault destroys a deleted version: `undelete/` it first, or `DELETE metadata/` removes it permanently.",
  request_body(content = KvVersionsBody),
  params(
    ("path" = String, Path, description = "`<environment>/<name>`"),
    ("X-Vault-Token" = String, Header, description = "An AppRole login token, a Cicada session token (from a JWT login, `POST /auth/token` or the UI), or an api key as `<key>:<secret>`"),
  ),
  responses(
    (status = 204, description = "Versions destroyed"),
    (status = 400, description = "The current version was targeted, the secret is archived (an admin's answer), a path over 4096 bytes, or a name with surrounding whitespace", body = VaultErrors),
    (status = 403, description = "Needs checkpoint:delete on the environment (destroying versions removes their data for good)", body = VaultErrors),
    (status = 404, description = "No secret at the path, or an archived secret to a non-admin (empty `errors`)", body = VaultErrors),
  ),
)]
pub fn destroy_kv_versions() {}
