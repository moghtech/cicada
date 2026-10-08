use std::{path::PathBuf, sync::OnceLock};

use mogh_auth_client::config::{
  NamedOauthConfig, OidcConfig, TokenExchangeConfig, TrustedIssuer,
  empty_or_redacted,
};
use serde::Deserialize;

use crate::entities::{
  Timelength,
  config::{
    EnvAlias, logger::LogConfig, redact_unless_file, sanitize_address,
  },
};

/// # Cicada Core Environment Variables
///
/// You can override any fields of the [CoreConfig] by passing the associated
/// environment variable. The variables should be passed in the traditional `UPPER_SNAKE_CASE` format,
/// although the lower case format can still be parsed.
///
/// *Note.* The Cicada Core docker image includes the default core configuration found at
/// [https://github.com/moghtech/cicada/blob/main/config/core.config.toml](https://github.com/moghtech/cicada/blob/main/config/core.config.toml).
/// To configure the core api, you can either mount your own custom configuration file to
/// `/config/config.toml` inside the container,
/// or simply override whichever fields you need using the environment.
///
/// The logging variables (`CICADA_LOGGING_*`, `CICADA_PRETTY_STARTUP_CONFIG`,
/// `CICADA_UNSAFE_UNSANITIZED_STARTUP_CONFIG`) are read into [LogEnv](super::logger::LogEnv), the same
/// for Core and Periphery.
#[derive(Debug, Clone, Deserialize)]
pub struct Env {
  /// Specify a custom config path for the core config toml.
  /// Default: `/config`
  #[serde(
    default = "default_core_config_paths",
    alias = "cicada_config_path"
  )]
  pub cicada_config_paths: Vec<PathBuf>,
  /// If specifying folders, use this to narrow down which
  /// files will be matched to parse into the final [CoreConfig].
  /// Only files inside the folders which have names containing a keywords
  /// provided to `config_keywords` will be included.
  /// Keywords support wildcard matching syntax.
  #[serde(
    default = "super::default_config_keywords",
    alias = "cicada_config_keyword"
  )]
  pub cicada_config_keywords: Vec<String>,
  /// Will merge nested config objects across multiple
  /// config files. Default: `true`
  #[serde(default = "super::default_merge_nested_config")]
  pub cicada_merge_nested_config: bool,
  /// Will extend config arrays across multiple config files.
  /// Default: `true`
  #[serde(default = "super::default_extend_config_arrays")]
  pub cicada_extend_config_arrays: bool,
  /// Print some extra logs on startup to debug config loading issues.
  #[serde(default)]
  pub cicada_config_debug: bool,

  /// Override `title`
  pub cicada_title: Option<String>,
  /// Override `host`
  pub cicada_host: Option<String>,
  /// Override `extra_hosts` (comma separated)
  pub cicada_extra_hosts: Option<Vec<String>>,
  /// Override `port`
  pub cicada_port: Option<u16>,
  /// Override `bind_ip`
  pub cicada_bind_ip: Option<String>,

  /// Override `jwt_secret`
  pub cicada_jwt_secret: Option<String>,
  /// Override `jwt_secret` from file
  pub cicada_jwt_secret_file: Option<PathBuf>,
  /// Override `jwt_ttl`
  pub cicada_jwt_ttl: Option<Timelength>,

  /// Override `private_key`
  pub cicada_private_key: Option<String>,
  /// Override `private_key` with file
  pub cicada_private_key_file: Option<PathBuf>,

  /// Override `database.uri`
  pub cicada_database_uri: Option<String>,
  /// Override `database.uri` with file
  pub cicada_database_uri_file: Option<PathBuf>,
  /// Override `database.username`
  pub cicada_database_username: Option<String>,
  /// Override `database.username` with file
  pub cicada_database_username_file: Option<PathBuf>,
  /// Override `database.password`
  pub cicada_database_password: Option<String>,
  /// Override `database.password` with file
  pub cicada_database_password_file: Option<PathBuf>,
  /// Override `database.db_name`
  pub cicada_database_db_name: Option<String>,
  /// Override `database.max_connections`
  pub cicada_database_max_connections: Option<u32>,
  /// Override `database.statement_timeout_secs`
  pub cicada_database_statement_timeout_secs: Option<u64>,

  /// Override `local_auth`
  pub cicada_local_auth: Option<bool>,
  /// Override `init_admin_username`
  pub cicada_init_admin_username: Option<String>,
  /// Override `init_admin_username` from file
  pub cicada_init_admin_username_file: Option<PathBuf>,
  /// Override `init_admin_password`
  pub cicada_init_admin_password: Option<String>,
  /// Override `init_admin_password` from file
  pub cicada_init_admin_password_file: Option<PathBuf>,
  /// Override `disable_user_registration`
  pub cicada_disable_user_registration: Option<bool>,
  /// Override `reauthentication_window_seconds`
  pub cicada_reauthentication_window_seconds: Option<u64>,
  /// Override `signed_request_timestamp_tolerance_ms`
  pub cicada_signed_request_timestamp_tolerance_ms: Option<u64>,
  /// Override `enable_new_users`
  pub cicada_enable_new_users: Option<bool>,
  /// Override `lock_login_credentials_for`
  pub cicada_lock_login_credentials_for: Option<Vec<String>>,

  /// Override `oidc.enabled`
  pub cicada_oidc_enabled: Option<bool>,
  /// Override `oidc.provider`
  pub cicada_oidc_provider: Option<String>,
  /// Override `oidc.redirect_host`
  pub cicada_oidc_redirect_host: Option<String>,
  /// Override `oidc.client_id`
  pub cicada_oidc_client_id: Option<String>,
  /// Override `oidc.client_id` from file
  pub cicada_oidc_client_id_file: Option<PathBuf>,
  /// Override `oidc.client_secret`
  pub cicada_oidc_client_secret: Option<String>,
  /// Override `oidc.client_secret` from file
  pub cicada_oidc_client_secret_file: Option<PathBuf>,
  /// Override `oidc.use_full_email`
  pub cicada_oidc_use_full_email: Option<bool>,
  /// Override `oidc.additional_audiences`
  pub cicada_oidc_additional_audiences: Option<Vec<String>>,
  /// Override `oidc.additional_audiences` from file
  pub cicada_oidc_additional_audiences_file: Option<PathBuf>,
  /// Override `oidc.auto_redirect`
  pub cicada_oidc_auto_redirect: Option<bool>,
  /// Override `oidc.additional_scopes`
  pub cicada_oidc_additional_scopes: Option<Vec<String>>,
  /// Override `oidc.groups_claim`
  pub cicada_oidc_groups_claim: Option<String>,
  /// Override `oidc.allowed_groups`
  pub cicada_oidc_allowed_groups: Option<Vec<String>>,
  /// Override `oidc.admin_groups`
  pub cicada_oidc_admin_groups: Option<Vec<String>>,
  /// Override `oidc_token_exchange.enabled`
  pub cicada_oidc_token_exchange_enabled: Option<bool>,
  /// Override `oidc_token_exchange.audiences`
  pub cicada_oidc_token_exchange_audiences: Option<Vec<String>>,
  /// Override `oidc_token_exchange.max_token_age_secs`
  pub cicada_oidc_token_exchange_max_token_age_secs: Option<u64>,

  /// Override `github_oauth.enabled`
  pub cicada_github_oauth_enabled: Option<bool>,
  /// Override `github_oauth.client_id` (alias `CICADA_GITHUB_OAUTH_ID`)
  #[serde(alias = "cicada_github_oauth_id")]
  pub cicada_github_oauth_client_id: Option<String>,
  /// Override `github_oauth.client_id` from file (alias `CICADA_GITHUB_OAUTH_ID_FILE`)
  #[serde(alias = "cicada_github_oauth_id_file")]
  pub cicada_github_oauth_client_id_file: Option<PathBuf>,
  /// Override `github_oauth.client_secret` (alias `CICADA_GITHUB_OAUTH_SECRET`)
  #[serde(alias = "cicada_github_oauth_secret")]
  pub cicada_github_oauth_client_secret: Option<String>,
  /// Override `github_oauth.client_secret` from file (alias `CICADA_GITHUB_OAUTH_SECRET_FILE`)
  #[serde(alias = "cicada_github_oauth_secret_file")]
  pub cicada_github_oauth_client_secret_file: Option<PathBuf>,

  /// Override `google_oauth.enabled`
  pub cicada_google_oauth_enabled: Option<bool>,
  /// Override `google_oauth.client_id` (alias `CICADA_GOOGLE_OAUTH_ID`)
  #[serde(alias = "cicada_google_oauth_id")]
  pub cicada_google_oauth_client_id: Option<String>,
  /// Override `google_oauth.client_id` from file (alias `CICADA_GOOGLE_OAUTH_ID_FILE`)
  #[serde(alias = "cicada_google_oauth_id_file")]
  pub cicada_google_oauth_client_id_file: Option<PathBuf>,
  /// Override `google_oauth.client_secret` (alias `CICADA_GOOGLE_OAUTH_SECRET`)
  #[serde(alias = "cicada_google_oauth_secret")]
  pub cicada_google_oauth_client_secret: Option<String>,
  /// Override `google_oauth.client_secret` from file (alias `CICADA_GOOGLE_OAUTH_SECRET_FILE`)
  #[serde(alias = "cicada_google_oauth_secret_file")]
  pub cicada_google_oauth_client_secret_file: Option<PathBuf>,
  /// Override `google_oauth_token_exchange.enabled`
  pub cicada_google_oauth_token_exchange_enabled: Option<bool>,
  /// Override `google_oauth_token_exchange.audiences`
  pub cicada_google_oauth_token_exchange_audiences:
    Option<Vec<String>>,
  /// Override `google_oauth_token_exchange.max_token_age_secs`
  pub cicada_google_oauth_token_exchange_max_token_age_secs:
    Option<u64>,

  /// Override `auth_rate_limit_disabled`
  pub cicada_auth_rate_limit_disabled: Option<bool>,
  /// Override `auth_rate_limit_max_attempts`
  pub cicada_auth_rate_limit_max_attempts: Option<u16>,
  /// Override `auth_rate_limit_window_seconds`
  pub cicada_auth_rate_limit_window_seconds: Option<u64>,
  /// Override `trusted_proxies`
  pub cicada_trusted_proxies: Option<Vec<String>>,
  /// Override `header_read_timeout_secs`
  pub cicada_header_read_timeout_secs: Option<u64>,

  /// Override `cors_allowed_origins`
  pub cicada_cors_allowed_origins: Option<Vec<String>>,
  /// Override `cors_allow_credentials`
  pub cicada_cors_allow_credentials: Option<bool>,
  /// Override `session_allow_cross_site`
  pub cicada_session_allow_cross_site: Option<bool>,

  /// Override `disable_implied_group_access`
  pub cicada_disable_implied_group_access: Option<bool>,

  /// Override `audit_read_dedupe_disabled`
  pub cicada_audit_read_dedupe_disabled: Option<bool>,
  /// Override `audit_log_retention_days`
  pub cicada_audit_log_retention_days: Option<u32>,

  /// Override `ssl_enabled`.
  pub cicada_ssl_enabled: Option<bool>,
  /// Override `ssl_key_file`
  pub cicada_ssl_key_file: Option<String>,
  /// Override `ssl_cert_file`
  pub cicada_ssl_cert_file: Option<String>,

  /// Override `repo_cache_path`
  pub cicada_repo_cache_path: Option<String>,

  /// Override `first_key_path`
  pub cicada_first_key_path: Option<String>,
  /// Override `skip_first_key_creation`
  pub cicada_skip_first_key_creation: Option<bool>,

  /// Override `ui_path`
  pub cicada_ui_path: Option<String>,
  /// Override `ui_index_force_no_cache`
  pub cicada_ui_index_force_no_cache: Option<bool>,
}

/// The second names of [Env]'s variables (its `#[serde(alias)]`s),
/// which Core cuts down to one when both are set
/// ([resolve_env_aliases](super::resolve_env_aliases)). Every alias
/// of [Env] has to be listed: a test holds it to that.
pub const ENV_ALIASES: &[EnvAlias] = &[
  EnvAlias {
    canonical: "CICADA_CONFIG_PATHS",
    alias: "CICADA_CONFIG_PATH",
  },
  EnvAlias {
    canonical: "CICADA_CONFIG_KEYWORDS",
    alias: "CICADA_CONFIG_KEYWORD",
  },
  EnvAlias {
    canonical: "CICADA_GITHUB_OAUTH_CLIENT_ID",
    alias: "CICADA_GITHUB_OAUTH_ID",
  },
  EnvAlias {
    canonical: "CICADA_GITHUB_OAUTH_CLIENT_ID_FILE",
    alias: "CICADA_GITHUB_OAUTH_ID_FILE",
  },
  EnvAlias {
    canonical: "CICADA_GITHUB_OAUTH_CLIENT_SECRET",
    alias: "CICADA_GITHUB_OAUTH_SECRET",
  },
  EnvAlias {
    canonical: "CICADA_GITHUB_OAUTH_CLIENT_SECRET_FILE",
    alias: "CICADA_GITHUB_OAUTH_SECRET_FILE",
  },
  EnvAlias {
    canonical: "CICADA_GOOGLE_OAUTH_CLIENT_ID",
    alias: "CICADA_GOOGLE_OAUTH_ID",
  },
  EnvAlias {
    canonical: "CICADA_GOOGLE_OAUTH_CLIENT_ID_FILE",
    alias: "CICADA_GOOGLE_OAUTH_ID_FILE",
  },
  EnvAlias {
    canonical: "CICADA_GOOGLE_OAUTH_CLIENT_SECRET",
    alias: "CICADA_GOOGLE_OAUTH_SECRET",
  },
  EnvAlias {
    canonical: "CICADA_GOOGLE_OAUTH_CLIENT_SECRET_FILE",
    alias: "CICADA_GOOGLE_OAUTH_SECRET_FILE",
  },
];

fn default_core_config_paths() -> Vec<PathBuf> {
  vec![PathBuf::from("/config")]
}

/// # Core Configuration File
///
/// The Core API initializes it's configuration by reading the environment,
/// parsing the [CoreConfig] schema from the file path specified by `env.cicada_config_path`,
/// and then applying any config field overrides specified in the environment.
///
/// *Note.* The Cicada Core docker image includes the default core configuration found at
/// [https://github.com/moghtech/cicada/blob/main/config/core.config.toml](https://github.com/moghtech/cicada/blob/main/config/core.config.toml).
/// To configure the core api, you can either mount your own custom configuration file to
/// `/config/config.toml` inside the container,
/// or simply override whichever fields you need using the environment.
///
/// Refer to the [example file](https://github.com/moghtech/cicada/blob/main/config/core.config.toml) for a full example.
#[derive(Debug, Clone, Deserialize)]
pub struct CoreConfig {
  // ===========
  // = General =
  // ===========
  /// The title of this Cicada Core deployment. Will be used in the browser page title.
  /// Default: 'Cicada'
  #[serde(default = "default_title")]
  pub title: String,

  /// The host to use with oauth redirect url, whatever host
  /// the user hits to access Cicada. eg `https://cicada.domain.com`.
  /// For oauth, only used without the user specifying the redirect
  /// url themselves.
  ///
  /// It is also the address signed requests are made for: a device
  /// (Periphery, the application loader) or a signing key client
  /// signs each request for the host of the address it reaches Core
  /// at, and Core accepts it for this host or one of `extra_hosts`.
  #[serde(default = "default_host")]
  pub host: String,

  /// More addresses Core is reached at, in the form of `host`
  /// (eg. `http://cicada-core:9220` inside a docker network, or
  /// `http://10.0.0.5:9220`). Signed requests (devices, signing
  /// keys, other Cores using this one as a provider) are accepted
  /// for these as well as for `host`: every address a signing
  /// client is configured with has to be one of them.
  ///
  /// The host is all that tells this Core from another to a signed
  /// request, so each address should be this Core's alone: never
  /// list the address of another Core (a request signed for it
  /// would be accepted here), and mind names several deployments
  /// share, like one service name in two docker networks.
  ///
  /// Default: none.
  #[serde(default)]
  pub extra_hosts: Vec<String>,

  /// Port the core web server runs on.
  /// Default: 9220.
  #[serde(default = "default_core_port")]
  pub port: u16,

  /// IP address the core server binds to.
  /// Default: `[::]`.
  #[serde(default = "default_core_bind_ip")]
  pub bind_ip: String,

  /// Core's key pair (X25519), which only identifies this Core: its
  /// public key is served at `/public_key` and by `GetCoreInfo`, for
  /// another Core using this one as a provider to check it is not
  /// itself. No request is verified with it, and no client needs it:
  /// signed requests are Ed25519 signatures, verified with the
  /// signer's public key alone.
  ///
  /// Supports openssl generated pem file, `openssl genpkey -algorithm X25519 -out private.key`.
  /// To load from file, use `private_key = "file:/path/to/private.key"`.
  ///
  /// If a file is specified and does not exist, will try to generate one at the path
  /// and use it going forward.
  ///
  /// Default: file:/config/keys/ccore.key
  #[serde(default = "default_private_key")]
  pub private_key: String,

  /// Configure database connection
  #[serde(default)]
  pub database: DatabaseConfig,

  // ================
  // = Auth / Login =
  // ================
  /// Enable login with local auth
  #[serde(default)]
  pub local_auth: bool,

  /// Create the first user from the config: on a fresh install (no
  /// user yet, workload users aside), Core creates an enabled super
  /// admin with this username and `init_admin_password` when it
  /// starts, so nobody has to race to the sign up form. Takes
  /// `local_auth`, as the user logs in with its password. Nothing
  /// is created once any user exists, and an empty username is
  /// no username.
  /// Default: none (no initial user is created)
  #[serde(default)]
  pub init_admin_username: Option<String>,

  /// The password of the user `init_admin_username` creates.
  /// Default: `changeme` (Core warns when the user is created with
  /// it: change it after the first login)
  #[serde(default = "default_init_admin_password")]
  pub init_admin_password: String,

  /// New users will be automatically enabled.
  #[serde(default)]
  pub enable_new_users: bool,

  /// Normally new users will be registered, but not enabled until an Admin enables them.
  /// With `disable_user_registration = true`, only the first user to sign up will be registered as a user.
  #[serde(default)]
  pub disable_user_registration: bool,

  /// List of usernames for which the update username / password
  /// APIs are disabled. Used by demo to lock the 'demo' : 'demo' login.
  ///
  /// To lock the api for all users, use `lock_login_credentials_for = ["__ALL__"]`
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub lock_login_credentials_for: Vec<String>,

  /// Optionally provide a specific jwt secret, which signs and
  /// verifies the session tokens: a random secret of at least 32
  /// bytes (eg. `openssl rand -base64 48`). Anyone who knows or
  /// guesses it can issue tokens for any user, and a shorter one can
  /// be guessed offline from any token: Core logs a warning for it.
  /// Passing nothing or an empty string will cause one to be generated
  /// (sessions then end on restart).
  /// Default: "" (empty string)
  #[serde(default)]
  pub jwt_secret: String,

  /// Control how long distributed JWT remain valid for.
  /// Default: `1-day`.
  #[serde(default = "default_jwt_ttl")]
  pub jwt_ttl: Timelength,

  /// OIDC login configuration
  #[serde(default)]
  pub oidc: OidcConfig,

  /// Github oauth login configuration
  #[serde(default)]
  pub github_oauth: NamedOauthConfig,

  /// Google oauth login configuration
  #[serde(default)]
  pub google_oauth: NamedOauthConfig,

  /// Let tokens issued by the OIDC provider (`oidc`) be exchanged
  /// for a Cicada token at `POST /auth/token` (RFC 8693 Token
  /// Exchange), without sending the user through the browser.
  /// The user must have logged in with the provider once.
  /// Default: disabled.
  #[serde(default)]
  pub oidc_token_exchange: TokenExchangeConfig,

  /// [Self::oidc_token_exchange] for the Google provider
  /// (`google_oauth`). Github issues no signed tokens to exchange.
  /// Default: disabled.
  #[serde(default)]
  pub google_oauth_token_exchange: TokenExchangeConfig,

  /// Token issuers trusted for workload identity: machines (CI
  /// jobs, Kubernetes service accounts, ...) exchange the token
  /// their platform issues them for a short lived Cicada token at
  /// `POST /auth/token`, instead of holding an api key. Each rule
  /// of an issuer acts as its own user, with the rule's groups.
  ///
  /// Config file only. Every rule needs an `id` unique within its
  /// issuer (`a-z A-Z 0-9 - _`): rules sharing one are refused, and
  /// their user disabled. Changes reach the users of the rules at
  /// the next start (a rule disabled there disables its user). More
  /// issuers can be stored on the database over the auth api by
  /// super admins.
  /// Default: none.
  #[serde(default, skip_serializing_if = "Vec::is_empty")]
  pub trusted_issuers: Vec<TrustedIssuer>,

  /// Requests of the auth management api which change how a user
  /// (or, for the login provider / trusted issuer requests, anyone)
  /// can log in are only accepted with a login at most this many
  /// seconds old: passwords, usernames, 2FA, linked logins, new api
  /// keys. Older sessions get `403` and have to log in again, so a
  /// leaked session token is not enough to take an account over
  /// for good. A session from token exchange (`/auth/token`, an
  /// external login's `ExchangeExternalForJwt`, the Vault api's jwt
  /// login) counts from when the provider authenticated the user
  /// (its token's `auth_time`, else `iat`), not from the exchange,
  /// and a browser external login from when the provider's callback
  /// completed it, not from when the UI redeemed it. The login
  /// provider / trusted issuer requests alone
  /// also take the api key of a super admin (Terraform, scripts),
  /// which has no login to be recent; the account requests refuse
  /// api keys (`403`) whatever this is set to. `0` disables the
  /// check on sessions.
  /// Default: `900` (15 minutes).
  #[serde(default = "default_reauthentication_window_seconds")]
  pub reauthentication_window_seconds: u64,

  /// How far the `X-API-TIMESTAMP` of a signed request (a user's
  /// signing key, a device, onboarding or recovery key) may be
  /// from Core's clock, in milliseconds: the clock difference (plus
  /// the latency of the request headers) signing clients may have.
  /// The body must then arrive within this plus 30 seconds of the
  /// timestamp (`408` otherwise), which is also how long a captured
  /// request stays fresh: Core refuses the exact same signature a
  /// second time within it (per Core instance), and a stale one
  /// always. Raise it for clients
  /// without a synchronized clock (NTP), at most `60000`.
  /// Default: `1000`.
  #[serde(default = "default_signed_request_timestamp_tolerance_ms")]
  pub signed_request_timestamp_tolerance_ms: u64,

  // =================
  // = Rate Limiting =
  // =================
  /// Disable the auth rate limiter.
  #[serde(default)]
  pub auth_rate_limit_disabled: bool,

  /// Set the max allowed attempts per IP
  #[serde(default = "default_auth_rate_limit_max_attempts")]
  pub auth_rate_limit_max_attempts: u16,

  #[serde(default = "default_auth_rate_limit_window_seconds")]
  pub auth_rate_limit_window_seconds: u64,

  // ===================
  // = Trusted Proxies =
  // ===================
  /// Which socket peers are trusted to set the client ip through
  /// the `X-Forwarded-For` / `X-Real-IP` headers. The client ip
  /// drives the auth rate limiter and the user / device / api key
  /// `cidr_whitelist` checks, so only list the reverse proxies in
  /// front of Core. Entries are CIDR ranges or bare ips, or one of
  /// the keywords `private` (loopback + RFC 1918 / ULA ranges, the
  /// default when empty), `none` (never trust the headers) and
  /// `all` (trust every peer; only safe when Core is unreachable
  /// except through the proxy). Every trusted proxy must append to
  /// (or overwrite) `X-Forwarded-For`. ⚠️ `private` also trusts any
  /// private peer which is no proxy: Docker's userland proxy
  /// (published ports reached over IPv6), rootless Docker / Podman,
  /// Kubernetes SNAT or a VPN hand Core connections from a private
  /// address, whose headers the client sets. Use `none` when nothing
  /// sits in front of Core.
  #[serde(default)]
  pub trusted_proxies: Vec<String>,

  /// How many seconds Core waits for a client to send the headers
  /// of a request before closing the connection, so clients can't
  /// hold connections open by sending nothing, or their headers
  /// slowly. Counted from the connection being accepted for the
  /// first request, and on a kept alive http/1 connection from the
  /// previous response, so idle kept alive connections are closed
  /// after that long too. Behind a reverse proxy or load balancer
  /// which keeps its connections to Core open longer than this
  /// (Google Cloud's Application Load Balancer: 600 seconds), set
  /// it above the proxy's backend keep alive (eg. `620`): the
  /// proxy can otherwise send a request on a connection Core is
  /// closing, and answer `502`. `0` waits without a limit.
  /// Default: `30`.
  #[serde(default = "default_header_read_timeout_secs")]
  pub header_read_timeout_secs: u64,

  // =======
  // = CORS =
  // =======
  /// List of additional CORS allowed origins.
  /// Example: `["https://cicada.example.com", "https://app.example.com"]`.
  #[serde(default)]
  pub cors_allowed_origins: Vec<String>,

  /// Allow credentials from additional origins.
  #[serde(default)]
  pub cors_allow_credentials: bool,

  /// Use SameSite=None (actually allows samesite) instead of SameSite=Lax.
  /// The third option, SameSite=Strict, won't work with external login,
  /// as the session cookie will be lost on redirect with auth provider.
  /// SameSite=None requires a `Secure` cookie, so this only works when
  /// `host` is https (or localhost). Only needed cross site: the UI
  /// on another origin of the same site works without it. The
  /// session cookie is host only (`__Host-id` on https).
  #[serde(default)]
  pub session_allow_cross_site: bool,

  // ==========
  // = Access =
  // ==========
  /// Turn off implied group access: every grant then comes from a
  /// policy. Otherwise a group reads the environment whose path is
  /// the group's name and the filesystem of the group's name, with
  /// no policy: users and devices in group `app1` read the
  /// environment `app1` and the filesystem `app1`. Turn it off when
  /// group names come from elsewhere, eg. an OIDC provider's
  /// `groups_claim`, and must not reach an environment or
  /// filesystem by matching its name.
  /// Default: false
  #[serde(default)]
  pub disable_implied_group_access: bool,

  // =========
  // = Audit =
  // =========
  /// Disable audit log read windowing. Repeated successful reads
  /// of the same resource by the same client within a one hour
  /// window normally collapse into one audit record with an
  /// incremented count; disabling records every read as its own
  /// row.
  #[serde(default)]
  pub audit_read_dedupe_disabled: bool,

  /// How many days audit log records are kept. Records older
  /// than this are pruned by a background task, once at startup
  /// and then hourly, in small batches. Deduped read records age
  /// out by their first read (`created_at`) like every other row.
  /// Set to `0` to keep records forever.
  /// Default: `90`.
  #[serde(default = "default_audit_log_retention_days")]
  pub audit_log_retention_days: u32,

  // ===========
  // = Logging =
  // ===========
  /// Logging configuration
  #[serde(default)]
  pub logging: LogConfig,

  /// Pretty-log (multi-line) the startup config
  /// for easier human readability.
  #[serde(default)]
  pub pretty_startup_config: bool,

  /// Unsafe: logs unsanitized config on startup,
  /// in order to verify everything is being
  /// passed correctly.
  #[serde(default)]
  pub unsafe_unsanitized_startup_config: bool,

  // =======
  // = SSL =
  // =======
  /// Whether to enable ssl.
  #[serde(default)]
  pub ssl_enabled: bool,

  /// Path to the ssl key.
  /// Default: `/config/ssl/key.pem`.
  #[serde(default = "default_ssl_key_file")]
  pub ssl_key_file: String,

  /// Path to the ssl cert.
  /// Default: `/config/ssl/cert.pem`.
  #[serde(default = "default_ssl_cert_file")]
  pub ssl_cert_file: String,

  /// Directory holding the bare repository caches of Git kind
  /// filesystem providers. Purely a cache — safe to clear, and a
  /// tmpfs mount works — refetched on the next sync. A repository's
  /// cache is removed once no filesystem sources it any more
  /// (source changes, filesystem purges, endpoint changes, and a
  /// sweep at startup), and re-cloned by its next sync once it
  /// holds more than 50 packs (one per sync bringing changes).
  /// Default: `/repo-cache`.
  #[serde(default = "default_repo_cache_path")]
  pub repo_cache_path: String,

  // =============
  // = FIRST KEY =
  // =============
  /// A new install (no encryption key yet, archived ones included)
  /// gets its first encryption key when Core starts: a Disk key
  /// named `Local`, holding the *Default* and *App Key* flags, with
  /// its key file generated at this path (an existing file there
  /// is adopted). It is a regular key afterwards. Back the file up
  /// with the database, like any Disk key file: without it the
  /// data under the key is unreadable.
  /// Default: `/config/keys/local.ec`
  #[serde(default = "default_first_key_path")]
  pub first_key_path: String,

  /// Skip creating the first encryption key. The install then has
  /// no encryption key until an admin creates one.
  /// Default: false
  #[serde(default)]
  pub skip_first_key_creation: bool,

  // =======
  // = DEV =
  // =======
  /// The path to the built ui static folder.
  #[serde(default = "default_ui_path")]
  pub ui_path: String,

  /// The `index.html` is always served with `Cache-Control:
  /// no-cache` and a content hash ETag (revalidated on every load).
  /// This drops the ETag, so it is downloaded in full every time.
  #[serde(default)]
  pub ui_index_force_no_cache: bool,
}

fn default_title() -> String {
  String::from("Cicada")
}

fn default_first_key_path() -> String {
  String::from("/config/keys/local.ec")
}

/// The password of the init admin when the config sets none.
pub const DEFAULT_INIT_ADMIN_PASSWORD: &str = "changeme";

fn default_init_admin_password() -> String {
  String::from(DEFAULT_INIT_ADMIN_PASSWORD)
}

fn default_repo_cache_path() -> String {
  String::from("/repo-cache")
}

fn default_host() -> String {
  String::from("https://cicada.example.com")
}

fn default_core_port() -> u16 {
  9220
}

fn default_core_bind_ip() -> String {
  "[::]".to_string()
}

fn default_private_key() -> String {
  String::from("file:/config/keys/ccore.key")
}

fn default_jwt_ttl() -> Timelength {
  Timelength::OneDay
}

fn default_reauthentication_window_seconds() -> u64 {
  15 * 60
}

fn default_signed_request_timestamp_tolerance_ms() -> u64 {
  1_000
}

fn default_auth_rate_limit_max_attempts() -> u16 {
  5
}

fn default_auth_rate_limit_window_seconds() -> u64 {
  15
}

fn default_header_read_timeout_secs() -> u64 {
  30
}

fn default_audit_log_retention_days() -> u32 {
  90
}

fn default_ssl_key_file() -> String {
  "/config/ssl/key.pem".to_string()
}

fn default_ssl_cert_file() -> String {
  "/config/ssl/cert.pem".to_string()
}

fn default_ui_path() -> String {
  "/app/ui".to_string()
}

impl Default for CoreConfig {
  fn default() -> Self {
    Self {
      title: default_title(),
      host: default_host(),
      extra_hosts: Default::default(),
      port: default_core_port(),
      bind_ip: default_core_bind_ip(),
      jwt_secret: Default::default(),
      jwt_ttl: default_jwt_ttl(),
      private_key: default_private_key(),
      database: Default::default(),
      local_auth: Default::default(),
      init_admin_username: Default::default(),
      init_admin_password: default_init_admin_password(),
      disable_user_registration: Default::default(),
      enable_new_users: Default::default(),
      lock_login_credentials_for: Default::default(),
      oidc: Default::default(),
      github_oauth: Default::default(),
      google_oauth: Default::default(),
      oidc_token_exchange: Default::default(),
      google_oauth_token_exchange: Default::default(),
      trusted_issuers: Default::default(),
      reauthentication_window_seconds:
        default_reauthentication_window_seconds(),
      signed_request_timestamp_tolerance_ms:
        default_signed_request_timestamp_tolerance_ms(),
      auth_rate_limit_disabled: Default::default(),
      auth_rate_limit_max_attempts:
        default_auth_rate_limit_max_attempts(),
      auth_rate_limit_window_seconds:
        default_auth_rate_limit_window_seconds(),
      trusted_proxies: Default::default(),
      header_read_timeout_secs: default_header_read_timeout_secs(),
      cors_allowed_origins: Default::default(),
      cors_allow_credentials: Default::default(),
      session_allow_cross_site: Default::default(),
      disable_implied_group_access: Default::default(),
      audit_read_dedupe_disabled: Default::default(),
      audit_log_retention_days: default_audit_log_retention_days(),
      logging: Default::default(),
      pretty_startup_config: Default::default(),
      unsafe_unsanitized_startup_config: Default::default(),
      ssl_enabled: Default::default(),
      ssl_key_file: default_ssl_key_file(),
      ssl_cert_file: default_ssl_cert_file(),
      repo_cache_path: default_repo_cache_path(),
      first_key_path: default_first_key_path(),
      skip_first_key_creation: Default::default(),
      ui_path: default_ui_path(),
      ui_index_force_no_cache: Default::default(),
    }
  }
}

impl CoreConfig {
  pub fn sanitized(&self) -> CoreConfig {
    let mut config = self.clone();
    config.oidc.sanitize();
    config.github_oauth.sanitize();
    config.google_oauth.sanitize();
    CoreConfig {
      title: config.title,
      host: sanitize_address(&config.host),
      extra_hosts: config
        .extra_hosts
        .iter()
        .map(|host| sanitize_address(host))
        .collect(),
      port: config.port,
      bind_ip: config.bind_ip,
      jwt_secret: empty_or_redacted(&config.jwt_secret),
      jwt_ttl: config.jwt_ttl,
      private_key: redact_unless_file(&self.private_key),
      database: config.database.sanitized(),
      local_auth: config.local_auth,
      init_admin_username: config.init_admin_username,
      init_admin_password: empty_or_redacted(
        &config.init_admin_password,
      ),
      disable_user_registration: config.disable_user_registration,
      enable_new_users: config.enable_new_users,
      lock_login_credentials_for: config.lock_login_credentials_for,
      oidc: config.oidc,
      github_oauth: config.github_oauth,
      google_oauth: config.google_oauth,
      oidc_token_exchange: config.oidc_token_exchange,
      google_oauth_token_exchange: config.google_oauth_token_exchange,
      // Public by nature: issuer urls, claim patterns, key sets.
      trusted_issuers: config.trusted_issuers,
      reauthentication_window_seconds: config
        .reauthentication_window_seconds,
      signed_request_timestamp_tolerance_ms: config
        .signed_request_timestamp_tolerance_ms,
      logging: config.logging.sanitized(),
      pretty_startup_config: config.pretty_startup_config,
      unsafe_unsanitized_startup_config: config
        .unsafe_unsanitized_startup_config,
      auth_rate_limit_disabled: config.auth_rate_limit_disabled,
      auth_rate_limit_max_attempts: config
        .auth_rate_limit_max_attempts,
      auth_rate_limit_window_seconds: config
        .auth_rate_limit_window_seconds,
      trusted_proxies: config.trusted_proxies,
      header_read_timeout_secs: config.header_read_timeout_secs,
      cors_allowed_origins: config.cors_allowed_origins,
      cors_allow_credentials: config.cors_allow_credentials,
      session_allow_cross_site: config.session_allow_cross_site,
      disable_implied_group_access: config
        .disable_implied_group_access,
      audit_read_dedupe_disabled: config.audit_read_dedupe_disabled,
      audit_log_retention_days: config.audit_log_retention_days,
      ssl_enabled: config.ssl_enabled,
      ssl_key_file: config.ssl_key_file,
      ssl_cert_file: config.ssl_cert_file,
      repo_cache_path: config.repo_cache_path,
      first_key_path: config.first_key_path,
      skip_first_key_creation: config.skip_first_key_creation,
      ui_path: config.ui_path,
      ui_index_force_no_cache: config.ui_index_force_no_cache,
    }
  }
}

/// Provide database connection information.
///
/// Cicada uses [PostgreSQL](https://www.postgresql.org/)
/// for persistance. If the configured database does not exist yet,
/// Cicada creates it on startup (the configured user needs the
/// CREATEDB privilege, or create the database manually).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct DatabaseConfig {
  /// Postgres connection string, eg.
  /// `postgres://username:password@localhost:5432/cicada`. The
  /// password may also be given as a `password` query parameter;
  /// the startup log redacts both forms.
  ///
  /// The username / password can also be given
  /// using the dedicated fields.
  #[serde(
    default = "default_database_uri",
    skip_serializing_if = "String::is_empty"
  )]
  pub uri: String,
  /// Database user username.
  /// Overrides any username given in the uri.
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub username: String,
  /// Database user password.
  /// Overrides any password given in the uri.
  #[serde(default, skip_serializing_if = "String::is_empty")]
  pub password: String,
  /// Database name. Which database to create the tables in.
  /// Only used when the uri does not already specify a database.
  /// Default: `cicada`.
  #[serde(default = "default_database_db_name")]
  pub db_name: String,
  /// The most connections Core keeps open to the database, which
  /// is how many queries it runs at once. At least 1: Core refuses
  /// to start with 0. Default: `10`.
  #[serde(default = "default_database_max_connections")]
  pub max_connections: u32,
  /// Every statement Core runs on its connections is cancelled
  /// after this many seconds (Postgres' `statement_timeout`, set
  /// on each connection as it opens). `0` sets none, the server's
  /// own `statement_timeout` applies (Postgres' default: no limit).
  /// At most 2147483 (Postgres' limit, in milliseconds). Default:
  /// `0`.
  #[serde(default)]
  pub statement_timeout_secs: u64,
}

fn default_database_uri() -> String {
  String::from("postgres://localhost:5432/cicada")
}

fn default_database_db_name() -> String {
  "cicada".to_string()
}

fn default_database_max_connections() -> u32 {
  10
}

impl Default for DatabaseConfig {
  fn default() -> Self {
    Self {
      uri: default_database_uri(),
      username: Default::default(),
      password: Default::default(),
      db_name: default_database_db_name(),
      max_connections: default_database_max_connections(),
      statement_timeout_secs: 0,
    }
  }
}

fn default_database_config() -> &'static DatabaseConfig {
  static DEFAULT_DATABASE_CONFIG: OnceLock<DatabaseConfig> =
    OnceLock::new();
  DEFAULT_DATABASE_CONFIG.get_or_init(Default::default)
}

impl DatabaseConfig {
  pub fn sanitized(&self) -> DatabaseConfig {
    DatabaseConfig {
      uri: sanitize_uri(&self.uri),
      username: empty_or_redacted(&self.username),
      password: empty_or_redacted(&self.password),
      db_name: self.db_name.clone(),
      max_connections: self.max_connections,
      statement_timeout_secs: self.statement_timeout_secs,
    }
  }

  pub fn is_default(&self) -> bool {
    self == default_database_config()
  }
}

/// The connection string query parameters the startup log shows
/// as written: the ones the Postgres driver (sqlx) reads which
/// carry no secret. `password` shows with its value redacted, and
/// any other parameter is redacted whole.
const VISIBLE_DATABASE_URI_PARAMS: &[&str] = &[
  "sslmode",
  "ssl-mode",
  "sslrootcert",
  "ssl-root-cert",
  "ssl-ca",
  "sslcert",
  "ssl-cert",
  "sslkey",
  "ssl-key",
  "statement-cache-capacity",
  "host",
  "hostaddr",
  "port",
  "dbname",
  "user",
  "application_name",
  "options",
];

/// Redacts the credentials of a database connection string for the
/// startup log: the password of its `user:password@` userinfo, and
/// the value of a `password` query parameter, which the Postgres
/// driver accepts as well. Host, database and the known driver
/// parameters (`sslmode`, ...) stay as written, for debugging;
/// unknown parameters and any fragment are redacted.
///
/// The string is split the way the url parser (which the driver
/// uses) splits it: it drops ASCII tabs and newlines anywhere and
/// trims leading and trailing control characters and spaces, the
/// authority runs to the first `/`, `?` or `#`, and its userinfo to
/// the last `@` within it, so an `@` in the query never moves the
/// split. A string that does not parse as a url, which Core could
/// not connect with either, is redacted whole: where a password
/// would sit in it is anyone's guess. So is one the parser reads
/// differently from what it most likely meant: without an
/// authority (`postgres:/u:p@h/db`, a path to the parser), or with
/// an `@` in its path (`postgres://u:12/p@h/db`, a `/` in the
/// password ending the authority early).
fn sanitize_uri(uri: &str) -> String {
  let Ok(url) = reqwest::Url::parse(uri) else {
    return empty_or_redacted(uri);
  };
  if !url.has_authority() {
    return empty_or_redacted(uri);
  }
  // As the parser reads it, so the raw pieces below line up with
  // its query pairs: a piece of only a tab is no pair to it.
  let normalized = uri
    .trim_matches(|c: char| c <= ' ')
    .chars()
    .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
    .collect::<String>();
  let Some((scheme, rest)) = normalized.split_once("://") else {
    return empty_or_redacted(uri);
  };
  let prefix = format!("{scheme}://");
  let (authority, tail) =
    rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
  let path = &tail[..tail.find(['?', '#']).unwrap_or(tail.len())];
  if path.contains('@') {
    return empty_or_redacted(uri);
  }
  let authority = match authority.rsplit_once('@') {
    Some((userinfo, host)) => match userinfo.split_once(':') {
      Some((user, password)) => {
        format!("{user}:{}@{host}", empty_or_redacted(password))
      }
      None => format!("{userinfo}@{host}"),
    },
    None => authority.to_string(),
  };
  let (tail, fragment) = match tail.split_once('#') {
    Some((tail, fragment)) => (tail, Some(fragment)),
    None => (tail, None),
  };
  let mut out = prefix + &authority;
  match tail.split_once('?') {
    Some((path, query)) => {
      // The parser's decoded keys, in order: it skips the empty
      // `&` separated pieces, like the loop below.
      let mut keys = url.query_pairs().map(|(key, _)| key);
      let query = query
        .split('&')
        .map(|pair| {
          if pair.is_empty() {
            return String::new();
          }
          let key = keys.next().unwrap_or_default();
          if key == "password" {
            let (raw_key, value) =
              pair.split_once('=').unwrap_or((pair, ""));
            format!("{raw_key}={}", empty_or_redacted(value))
          } else if VISIBLE_DATABASE_URI_PARAMS
            .contains(&key.as_ref())
            || key.starts_with("options[")
          {
            pair.to_string()
          } else {
            empty_or_redacted(pair)
          }
        })
        .collect::<Vec<_>>()
        .join("&");
      out.push_str(path);
      out.push('?');
      out.push_str(&query);
    }
    None => out.push_str(tail),
  }
  if let Some(fragment) = fragment {
    out.push('#');
    out.push_str(&empty_or_redacted(fragment));
  }
  out
}

#[cfg(feature = "core")]
impl mogh_server::ServerConfig for &CoreConfig {
  fn bind_ip(&self) -> &str {
    &self.bind_ip
  }
  fn port(&self) -> u16 {
    self.port
  }
  fn ssl_enabled(&self) -> bool {
    self.ssl_enabled
  }
  fn ssl_key_file(&self) -> &str {
    &self.ssl_key_file
  }
  fn ssl_cert_file(&self) -> &str {
    &self.ssl_cert_file
  }
  /// Invalid entries fail closed to trusting no proxy (the socket
  /// peer is the client ip). Core validates the list at startup
  /// and refuses to start on an invalid entry, so this only
  /// covers other `core` feature users.
  fn trusted_proxies(&self) -> mogh_server::TrustedProxies {
    mogh_server::TrustedProxies::from_config(&self.trusted_proxies)
      .unwrap_or_else(|e| {
        tracing::error!(
          "Invalid 'trusted_proxies' config, trusting no proxy | {e:#}"
        );
        mogh_server::TrustedProxies::None
      })
  }
  fn header_read_timeout(&self) -> Option<std::time::Duration> {
    (self.header_read_timeout_secs != 0).then(|| {
      std::time::Duration::from_secs(self.header_read_timeout_secs)
    })
  }
}

#[cfg(feature = "core")]
impl mogh_server::cors::CorsConfig for &CoreConfig {
  fn allowed_origins(&self) -> &[String] {
    &self.cors_allowed_origins
  }
  fn allow_credentials(&self) -> bool {
    self.cors_allow_credentials
  }
}

#[cfg(feature = "core")]
impl mogh_server::session::SessionConfig for &CoreConfig {
  fn host(&self) -> &str {
    &self.host
  }
  fn host_env_field(&self) -> &str {
    "CICADA_HOST"
  }
  fn expiry_seconds(&self) -> i64 {
    60
  }
  fn allow_cross_site(&self) -> bool {
    self.session_allow_cross_site
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  fn redacted() -> String {
    empty_or_redacted("x")
  }

  /// [ENV_ALIASES] lists every alias of [Env], each with the field
  /// it is an alias of: alone they fail the environment as a
  /// duplicate, resolved they read as the canonical name.
  #[test]
  fn env_aliases_are_all_listed() {
    super::super::tests::assert_env_aliases_listed::<Env>(
      include_str!("core.rs"),
      ENV_ALIASES,
    );
  }

  /// The userinfo password and a `password` query parameter are
  /// redacted wherever the url parser puts them, raw or percent
  /// encoded, and nothing else moves.
  #[test]
  fn sanitize_uri_redacts_passwords() {
    let r = redacted();
    for (uri, expected) in [
      // No credentials: unchanged.
      (
        "postgres://localhost:5432/cicada",
        String::from("postgres://localhost:5432/cicada"),
      ),
      ("postgres://u@h/db", String::from("postgres://u@h/db")),
      // Userinfo, the user kept.
      (
        "postgres://u:p@h:5432/db",
        format!("postgres://u:{r}@h:5432/db"),
      ),
      (
        "postgres://u:p@h/db?sslmode=require",
        format!("postgres://u:{r}@h/db?sslmode=require"),
      ),
      // A raw `@` in the password belongs to the userinfo (the
      // last `@` of the authority splits it), an encoded one too.
      ("postgres://u:p@ss@h/db", format!("postgres://u:{r}@h/db")),
      (
        "postgres://u:p%40s%3As@h/db",
        format!("postgres://u:{r}@h/db"),
      ),
      // The query form the driver accepts.
      (
        "postgres://h:5432/db?user=u&password=p",
        format!("postgres://h:5432/db?user=u&password={r}"),
      ),
      (
        "postgres://u@h/db?password=p&sslmode=verify-full",
        format!("postgres://u@h/db?password={r}&sslmode=verify-full"),
      ),
      // An encoded key is the same parameter to the driver.
      (
        "postgres://h/db?pass%77ord=p",
        format!("postgres://h/db?pass%77ord={r}"),
      ),
      // An `@` in the query does not move the authority split.
      (
        "postgres://u:p@h/db?application_name=me@corp&password=x@y",
        format!(
          "postgres://u:{r}@h/db?application_name=me@corp&password={r}"
        ),
      ),
      (
        "postgres://h/db?application_name=a@b",
        String::from("postgres://h/db?application_name=a@b"),
      ),
      // Unknown parameters and fragments are redacted whole.
      (
        "postgres://h/db?sslpassword=p",
        format!("postgres://h/db?{r}"),
      ),
      (
        "postgres://u:5432#ss@h/db",
        format!("postgres://u:5432#{r}"),
      ),
      // The parser drops tabs and newlines anywhere (and trims
      // the ends): a piece of only such a character is no query
      // pair, and does not shift the keys onto the password.
      (
        "postgres://h/db?\t&password=p&sslmode=require",
        format!("postgres://h/db?&password={r}&sslmode=require"),
      ),
      (
        "postgres://u@h/db?user=u&\n&password=p&host=h",
        format!("postgres://u@h/db?user=u&&password={r}&host=h"),
      ),
      (
        "postgres://h/db?\r&password=p",
        format!("postgres://h/db?&password={r}"),
      ),
      (
        "postgres://h/db?pass\tword=p",
        format!("postgres://h/db?password={r}"),
      ),
      (" postgres://u:p@h/db\n", format!("postgres://u:{r}@h/db")),
      // No authority (missing its `//`, the rest is a path to the
      // parser), or an `@` in the path (a `/` in the password ends
      // the authority early): the parser's reading is not what was
      // meant, and where the password sits unclear, all of it goes.
      ("u:p@h/db", r.clone()),
      ("postgres:/u:p@h/db", r.clone()),
      ("postgres://u:12/p@h/db", r.clone()),
      // Not a url at all (a raw `#` in the password leaves the
      // port unparseable): nothing to go by, all of it goes.
      ("postgres://u:p#ss@h/db", r.clone()),
      ("hunter2", r.clone()),
      ("", String::new()),
    ] {
      assert_eq!(sanitize_uri(uri), expected, "{uri}");
    }
  }

  /// Every secret the startup log would show is redacted, a
  /// `file:` private key (a path) stays readable.
  #[test]
  fn core_config_sanitized_redacts_secrets() {
    let r = redacted();
    let mut config = CoreConfig {
      jwt_secret: String::from("jwt-secret"),
      private_key: String::from("inline-private-key"),
      init_admin_username: Some(String::from("admin")),
      init_admin_password: String::from("hunter2"),
      database: DatabaseConfig {
        uri: String::from(
          "postgres://db:5432/cicada?password=hunter2",
        ),
        username: String::from("cicada"),
        password: String::from("hunter2"),
        db_name: String::from("cicada"),
        ..Default::default()
      },
      ..Default::default()
    };
    config.oidc.client_secret = String::from("oidc-secret");
    config.github_oauth.client_secret = String::from("gh-secret");
    let sanitized = config.sanitized();
    assert_eq!(sanitized.jwt_secret, r);
    assert_eq!(sanitized.private_key, r);
    assert_eq!(
      sanitized.database.uri,
      format!("postgres://db:5432/cicada?password={r}")
    );
    assert_eq!(sanitized.database.password, r);
    // The init admin's name is no secret, its password is.
    assert_eq!(
      sanitized.init_admin_username.as_deref(),
      Some("admin")
    );
    assert_eq!(sanitized.init_admin_password, r);
    assert_eq!(sanitized.oidc.client_secret, r);
    assert_eq!(sanitized.github_oauth.client_secret, r);
    assert!(!format!("{sanitized:?}").contains("hunter2"));
    // An address is shown as it is, never with credentials (which
    // Core then refuses to start with).
    config.host = String::from("https://cicada.example.com");
    config.extra_hosts = vec![
      String::from("http://cicada-core:9120"),
      String::from("https://admin:hunter2@core.internal"),
    ];
    let sanitized = config.sanitized();
    assert_eq!(sanitized.host, "https://cicada.example.com");
    assert_eq!(sanitized.extra_hosts[0], "http://cicada-core:9120");
    assert!(!format!("{sanitized:?}").contains("hunter2"));
    config.host = String::from("https://admin:hunter2@core.internal");
    assert!(!format!("{:?}", config.sanitized()).contains("hunter2"));
    // So is the OTLP collector's address, its other parts kept.
    config.host = String::from("https://cicada.example.com");
    config.extra_hosts = Vec::new();
    config.logging.otlp_endpoint =
      String::from("https://otel:hunter2@otel.example.com:4318");
    let sanitized = config.sanitized();
    assert!(!format!("{sanitized:?}").contains("hunter2"));
    assert!(
      sanitized
        .logging
        .otlp_endpoint
        .contains("otel.example.com:4318")
    );
    config.logging.otlp_endpoint =
      String::from("http://otel-collector:4318");
    assert_eq!(
      config.sanitized().logging.otlp_endpoint,
      "http://otel-collector:4318"
    );
    // Empty stays empty (not set), a key file path stays visible.
    config.jwt_secret = String::new();
    config.private_key = String::from("file:/config/keys/core.key");
    let sanitized = config.sanitized();
    assert_eq!(sanitized.jwt_secret, "");
    assert_eq!(sanitized.private_key, "file:/config/keys/core.key");
  }
}
