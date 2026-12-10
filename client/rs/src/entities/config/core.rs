use std::sync::OnceLock;

use mogh_auth_client::config::{
  NamedOauthConfig, OidcConfig, PostQuantumSignatures,
  TokenExchangeConfig, empty_or_redacted,
};
use serde::{Deserialize, Serialize};

use crate::entities::{
  Timelength,
  config::{logger::LogConfig, sanitize_address},
};

/// # Core Configuration File
///
/// Core loads its configuration from the files (or folders)
/// `CICADA_CONFIG_PATHS` names (default `/config`), then applies the
/// environment over them: each field has a variable, `CICADA_` and
/// the field's path uppercased (`host` is `CICADA_HOST`,
/// `database.uri` is `CICADA_DATABASE_URI`), and every variable can
/// be given as a file instead (`CICADA_DATABASE_URI_FILE`, eg. a
/// docker secret). A variable set blank counts as unset, a list
/// variable is comma separated. Core's `config::env` module lists the
/// variables (mogh_config's `EnvSource`).
///
/// *Note.* The Cicada Core docker image includes the default core configuration found at
/// [https://github.com/moghtech/cicada/blob/main/config/core.config.toml](https://github.com/moghtech/cicada/blob/main/config/core.config.toml).
/// To configure the core api, you can either mount your own custom configuration file to
/// `/config/config.toml` inside the container,
/// or simply override whichever fields you need using the environment.
///
/// Refer to the [example file](https://github.com/moghtech/cicada/blob/main/config/core.config.toml) for a full example.
///
/// The OIDC login provider of the Core config: the auth server's
/// [OidcConfig] without its admin groups. Cicada makes no admin
/// from a login: map the provider's groups (`groups_claim`) onto
/// users and grant them access through policies naming the groups.
#[derive(Clone, Default, PartialEq, Hash, Serialize, Deserialize)]
pub struct CoreOidcConfig {
  /// Enable login with configured OIDC provider.
  #[serde(default)]
  pub enabled: bool,
  /// Configure OIDC provider address for communication directly
  /// with Core. It needs to be reachable from Core.
  ///
  /// `https://accounts.example.internal/application/o/appname`
  #[serde(default)]
  pub provider: String,
  /// Configure OIDC user redirect host: the host users are
  /// redirected to in their browser, which may differ from the
  /// `provider` host. Do not include the `path` part, it is
  /// inferred from the provider path. If not provided, the host is
  /// the same as `provider`'s, eg. `https://accounts.example.external`.
  #[serde(default)]
  pub redirect_host: String,
  /// Set OIDC client id
  ///
  /// Alias: 'id'
  #[serde(default)]
  #[serde(alias = "id")]
  pub client_id: String,
  /// Set OIDC client secret
  ///
  /// Alias: 'secret'
  #[serde(default)]
  #[serde(alias = "secret")]
  pub client_secret: String,
  /// Use the full email for usernames. Otherwise, the @address is
  /// stripped, making usernames more concise.
  #[serde(default)]
  pub use_full_email: bool,
  /// Your OIDC provider may set additional audiences other than
  /// `client_id`: they must be added here to make claims
  /// verification work.
  #[serde(default)]
  pub additional_audiences: Vec<String>,
  /// Automatically redirect unauthenticated users to the OIDC
  /// provider instead of showing the login page.
  #[serde(default)]
  pub auto_redirect: bool,
  /// Additional scopes to request from the provider, on top of
  /// `openid`, `profile` and `email`.
  ///
  /// The `groups` scope is requested automatically when the
  /// `groups` claim is used and the provider advertises the scope
  /// (`scopes_supported`). Other scopes needed for the groups
  /// claim, eg. `roles`, must be added here.
  #[serde(default)]
  pub additional_scopes: Vec<String>,
  /// The claim containing the groups the user belongs to, eg.
  /// `groups`. Nested claims can be reached with a dotted path, eg.
  /// `realm_access.roles`. The groups become the user's groups on
  /// every login.
  ///
  /// Group extraction is disabled if this is empty (default),
  /// unless `allowed_groups` is set, in which case it falls back to
  /// `groups`.
  #[serde(default)]
  pub groups_claim: String,
  /// Only allow OIDC login, signup and account linking for users in
  /// at least one of these groups. Empty allows all users
  /// (default).
  ///
  /// If the provider does not send any group information for the
  /// user, they are rejected.
  #[serde(default)]
  pub allowed_groups: Vec<String>,
}

/// The client secret is redacted.
impl std::fmt::Debug for CoreOidcConfig {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("CoreOidcConfig")
      .field("enabled", &self.enabled)
      .field("provider", &self.provider)
      .field("redirect_host", &self.redirect_host)
      .field("client_id", &self.client_id)
      .field("client_secret", &empty_or_redacted(&self.client_secret))
      .field("use_full_email", &self.use_full_email)
      .field("additional_audiences", &self.additional_audiences)
      .field("auto_redirect", &self.auto_redirect)
      .field("additional_scopes", &self.additional_scopes)
      .field("groups_claim", &self.groups_claim)
      .field("allowed_groups", &self.allowed_groups)
      .finish()
  }
}

impl CoreOidcConfig {
  /// The client id and secret redacted, for the config Core logs
  /// and serves.
  pub fn sanitize(&mut self) {
    self.client_id = empty_or_redacted(&self.client_id);
    self.client_secret = empty_or_redacted(&self.client_secret);
  }
}

/// The provider as the auth server takes it: no admin groups.
impl From<CoreOidcConfig> for OidcConfig {
  fn from(config: CoreOidcConfig) -> OidcConfig {
    OidcConfig {
      enabled: config.enabled,
      provider: config.provider,
      redirect_host: config.redirect_host,
      client_id: config.client_id,
      client_secret: config.client_secret,
      use_full_email: config.use_full_email,
      additional_audiences: config.additional_audiences,
      auto_redirect: config.auto_redirect,
      additional_scopes: config.additional_scopes,
      groups_claim: config.groups_claim,
      allowed_groups: config.allowed_groups,
      admin_groups: Vec::new(),
    }
  }
}

/// ⚠️ `Serialize` is for Core's environment table alone, derived
/// from `CoreConfig::default()` (mogh_config's `fields_of`). Never
/// serialize a loaded config: it holds secrets (the jwt secret,
/// passwords, client secrets). Log the [sanitized](Self::sanitized)
/// copy through `Debug` instead.
#[derive(Debug, Clone, Serialize, Deserialize)]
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
  /// user yet, workload users aside), Core creates an enabled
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

  /// Give the init admin a signing key as it is created, from this
  /// public key (an Ed25519 key, PEM or base64 SPKI, which may be
  /// followed by `.` and the fingerprint of its post-quantum key:
  /// enrolled from the start), so an
  /// automation holds a credential before anyone logs in. The
  /// private key stays with the automation, which signs its
  /// requests with it. The key is created with the user, in the
  /// same step, with `init_admin_signing_key_name`,
  /// `init_admin_signing_key_expires` and
  /// `init_admin_signing_key_cidr_whitelist`: a key setting Core
  /// refuses creates neither, with the reason in the log. Takes
  /// `init_admin_username`, and an empty key is no key.
  /// Default: none (no signing key is created)
  #[serde(default)]
  pub init_admin_signing_key: Option<String>,

  /// The name of the init admin's signing key.
  /// Default: `init-admin`
  #[serde(default = "default_init_admin_signing_key_name")]
  pub init_admin_signing_key_name: String,

  /// When the init admin's signing key expires, counted from its
  /// creation: `0` never, or a count with a unit, `s` seconds, `m`
  /// minutes, `h` hours, `d` days, `w` weeks, `y` years of 365 days
  /// (`90d`, `12h`). See [parse_expiry].
  /// Default: `0`
  #[serde(default = "default_init_admin_signing_key_expires")]
  pub init_admin_signing_key_expires: String,

  /// The source ips requests signed with the init admin's signing
  /// key are accepted from: CIDR ranges (`10.0.0.0/8`) or bare ips,
  /// on top of the user's own whitelist. Empty allows every ip.
  /// Default: `[]`
  #[serde(default)]
  pub init_admin_signing_key_cidr_whitelist: Vec<String>,

  /// New users will be automatically enabled.
  #[serde(default)]
  pub enable_new_users: bool,

  /// Normally new users will be registered, but not enabled until a user holding `user:update` enables them.
  /// With `disable_user_registration = true`, only the first user to sign up will be registered as a user.
  #[serde(default)]
  pub disable_user_registration: bool,

  /// List of usernames for which the update username / password
  /// APIs are disabled. Used by demo to lock the 'demo' : 'demo' login.
  /// A locked user changes nothing of how it logs in (password,
  /// username, second factors, linked logins) and creates no api
  /// keys or signing keys, which would outlive the lock; it still
  /// deletes its keys.
  ///
  /// To lock the api for all users, use `lock_login_credentials_for = ["__ALL__"]`
  #[serde(default)]
  pub lock_login_credentials_for: Vec<String>,

  /// Optionally provide a specific jwt secret, which signs and
  /// verifies the session tokens: a random secret of at least 32
  /// bytes (eg. `openssl rand -base64 48`). Anyone who knows or
  /// guesses it can issue tokens for any user, and a shorter one can
  /// be guessed offline from any token: Core refuses to start with
  /// one. Passing nothing or an empty string will cause one to be
  /// generated (sessions then end on restart).
  /// Default: "" (empty string)
  #[serde(default)]
  pub jwt_secret: String,

  /// Control how long distributed JWT remain valid for.
  /// Default: `1-day`.
  #[serde(default = "default_jwt_ttl")]
  pub jwt_ttl: Timelength,

  /// OIDC login configuration
  #[serde(default)]
  pub oidc: CoreOidcConfig,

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
  /// also take the api key of an admin (Terraform, scripts),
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
  /// second time within it (per Core instance, and after a restart
  /// every request signed before it started), and a stale one
  /// always. Raise it for clients without a synchronized clock (NTP)
  /// or on slow networks, at most `60000`.
  /// Default: `10000`.
  #[serde(default = "default_signed_request_timestamp_tolerance_ms")]
  pub signed_request_timestamp_tolerance_ms: u64,

  /// Which signed requests Core takes with the Ed25519 signature
  /// alone, for every credential which signs requests: users'
  /// signing keys, device keys, onboarding keys and recovery keys.
  /// Each Ed25519 key has an ML-DSA-65 key derived from its private
  /// key, and Cicada's clients sign with both. A credential is
  /// enrolled once Core keeps the fingerprint of its ML-DSA-65 key:
  /// registered as `<public key>.<fingerprint>` (as Cicada's
  /// clients register the keys they hold, and every onboarding and
  /// recovery key Core makes is stored), or from its first request
  /// signed with both keys.
  /// - `optional`: either signature, from every key.
  /// - `enrolled`: an enrolled key has to sign with both, one which
  ///   is not enrolled may sign with the Ed25519 key alone.
  /// - `required`: only enrolled keys, signing with both. A key
  ///   registered without its fingerprint is refused, and so is
  ///   `CreateSigningKey` (and `init_admin_signing_key`) without one.
  ///
  /// Whatever it says, a request signed with another ML-DSA-65 key
  /// than the enrolled one is refused.
  /// Default: `enrolled`.
  #[serde(default)]
  pub signed_request_post_quantum_signatures: PostQuantumSignatures,

  // =================
  // = Rate Limiting =
  // =================
  /// Disable the auth rate limiters: the failed attempts limiter
  /// (`auth_rate_limit_max_attempts`), and the login start limits
  /// (`auth_login_start_limit`).
  #[serde(default)]
  pub auth_rate_limit_disabled: bool,

  /// Set the max allowed attempts per IP
  #[serde(default = "default_auth_rate_limit_max_attempts")]
  pub auth_rate_limit_max_attempts: u16,

  #[serde(default = "default_auth_rate_limit_window_seconds")]
  pub auth_rate_limit_window_seconds: u64,

  /// How many external logins (OIDC / GitHub / Google and the stored
  /// login providers, and links of them) each client ip (IPv6
  /// clients per /64) can start at once. The allowance refills
  /// evenly over `auth_login_start_window_seconds`. Starting a login
  /// needs no credentials, and holds a login session until the
  /// provider's callback, so this keeps a flood of login starts from
  /// pushing the logins of other users out of the (bounded) session
  /// store.
  ///
  /// The requests of logged in users which begin a login session
  /// (a link, or a passkey / TOTP enrollment) are limited per user
  /// instead, 10 at once, refilling over the same window.
  ///
  /// A refused login start is sent back to the login page with the
  /// error, a refused session start answered `429`. A start a
  /// browser makes from another site's page (eg. an image) is
  /// refused before it counts. The limits are mogh_auth_server's
  /// `LoginStartLimiter`.
  ///
  /// `0` disables both limits, as does `auth_rate_limit_disabled`.
  /// Default: `30`.
  #[serde(default = "default_auth_login_start_limit")]
  pub auth_login_start_limit: u32,

  /// The window `auth_login_start_limit` refills over, in seconds.
  /// `0` disables both limits.
  /// Default: `60`.
  #[serde(default = "default_auth_login_start_window_seconds")]
  pub auth_login_start_window_seconds: u64,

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

  /// The `Content-Security-Policy` header Core sends with every
  /// response: the line of defense behind React's escaping for a UI
  /// that keeps every account's session in the browser and shows
  /// decrypted secrets. Empty: no header.
  /// Default: [DEFAULT_CONTENT_SECURITY_POLICY], the policy mogh_ui's
  /// README names, which the UI works under (inline styles, `data:`
  /// and https images, `blob:` workers, the api on the page's own
  /// origin).
  ///
  /// The API docs page (`/docs`) is answered with this policy plus
  /// the sources it loads its script and fonts from
  /// (`mogh_server::docs_content_security_policy`), which the UI's
  /// pages do not get. A policy that sets `script-src` or `font-src`
  /// itself keeps it as it is there: name
  /// `https://cdn.jsdelivr.net/npm/@scalar/` and
  /// `https://fonts.scalar.com` in it for `/docs` to render.
  #[serde(default = "default_content_security_policy")]
  pub content_security_policy: String,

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
  /// filesystem by matching its name (for users alone, see
  /// `disable_user_implied_group_access`).
  /// Default: false
  #[serde(default)]
  pub disable_implied_group_access: bool,

  /// Implied group access for users alone, whatever
  /// `disable_implied_group_access` says: `true` turns it off for
  /// users, `false` keeps it on for them. Set it when only the
  /// users' group names come from elsewhere (an OIDC provider's
  /// `groups_claim`), so devices, whose groups an onboarding key or
  /// `device:update` sets, keep reading by group name.
  /// Default: unset (follows `disable_implied_group_access`)
  #[serde(default)]
  pub disable_user_implied_group_access: Option<bool>,

  /// Implied group access for devices alone, whatever
  /// `disable_implied_group_access` says: `true` turns it off for
  /// devices, `false` keeps it on for them.
  /// Default: unset (follows `disable_implied_group_access`)
  #[serde(default)]
  pub disable_device_implied_group_access: Option<bool>,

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
  /// Set to `0` to keep records forever (a number of days reaching
  /// back past the calendar, ~95 million, keeps them too, with a
  /// warning at startup).
  /// Default: `90`.
  #[serde(default = "default_audit_log_retention_days")]
  pub audit_log_retention_days: u32,

  /// How many hook runs each device's log keeps (the change hook
  /// runs devices report, shown on the device page). Each report
  /// cuts the device's log to its newest records under this cap,
  /// and the retention task that prunes the audit logs backstops
  /// it, so a lowered cap applies on the task's next pass. Set to
  /// `0` for no cap.
  /// Default: `500`.
  #[serde(default = "default_device_log_retention_cap")]
  pub device_log_retention_cap: u32,

  /// How many days hook run records are kept, pruned by the same
  /// task as the audit logs. Set to `0` to keep records for as
  /// long as `device_log_retention_cap` allows (a number of days
  /// reaching back past the calendar does the same, with a warning
  /// at startup).
  /// Default: `90`.
  #[serde(default = "default_device_log_retention_days")]
  pub device_log_retention_days: u32,

  // ===============
  // = Checkpoints =
  // ===============
  /// How many unnamed checkpoints each secret and each file keeps,
  /// where neither the secret, its environment, nor the file, its
  /// folders or its filesystem set a `checkpoint_retention` of
  /// their own. When Cicada writes a new checkpoint of a secret or
  /// a file, it removes that target's unnamed checkpoints beyond the
  /// newest this many, in the same transaction, as DeleteCheckpoint
  /// removes one: the remaining ones keep their version numbers. A
  /// named checkpoint is never removed this way and does not count,
  /// and the newest checkpoint of a target always stays. A lowered
  /// value applies to each target at its next checkpoint.
  /// Set to `0` to keep every checkpoint.
  /// Default: `10`.
  #[serde(default = "default_checkpoint_retention")]
  pub default_checkpoint_retention: u32,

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
  /// Git providers. Purely a cache — safe to clear, and a
  /// tmpfs mount works — refetched on the next sync. A repository's
  /// cache is removed once no filesystem sources it any more
  /// (source changes, filesystem purges, endpoint changes, and a
  /// sweep at startup), and re-cloned by its next sync once it
  /// holds more than 50 packs (one per sync bringing changes).
  /// A fetch receiving more than 2 GiB fails (the files at the
  /// synced ref are too large to sync): size it for the largest
  /// synced tree plus the packs of later changes.
  /// Default: `/repo-cache`.
  #[serde(default = "default_repo_cache_directory")]
  pub repo_cache_directory: String,

  // ========
  // = KEYS =
  // ========
  /// The directory holding Disk encryption key files. A Disk key
  /// created without a `path` gets the file `<name>.ec` here, and
  /// a relative `path` is resolved here, so the directory holds
  /// every key file but those given an absolute path. Persist it
  /// through a volume or bind mount, and back it up with the
  /// database: a Disk key's file is the only copy of its material,
  /// and without it the data under the key is unreadable.
  /// Default: `/config/keys`
  #[serde(default = "default_key_directory")]
  pub key_directory: String,

  /// A new install (no encryption key yet, archived ones included)
  /// gets its first encryption key when Core starts: a Disk key
  /// named `Local`, holding the *Default* and *App Key* flags, with
  /// its key file `Local.ec` generated in the key directory (an
  /// existing file there is adopted). It is a regular key
  /// afterwards. This skips it: the install then has no encryption
  /// key until one is created.
  /// Default: false
  #[serde(default)]
  pub skip_first_key_creation: bool,

  /// A new install (no policy and no user yet) gets a policy named
  /// `base` when Core starts: it applies to everyone (`groups =
  /// ["*"]`) and grants the `base` role, so every user can search,
  /// and read the dashboard counts and the archive overview within
  /// what their other capabilities show. A device holds nothing
  /// from it, the role having no secret or file capability. It is a
  /// regular policy afterwards. This skips it.
  /// Default: false
  #[serde(default)]
  pub skip_base_policy_creation: bool,

  // =======
  // = DEV =
  // =======
  /// The directory holding the built ui static files.
  #[serde(default = "default_ui_directory")]
  pub ui_directory: String,

  /// The `index.html` is always served with `Cache-Control:
  /// no-cache` and a content hash ETag (revalidated on every load).
  /// This drops the ETag, so it is downloaded in full every time.
  #[serde(default)]
  pub ui_index_force_no_cache: bool,
}

fn default_title() -> String {
  String::from("Cicada")
}

fn default_key_directory() -> String {
  String::from("/config/keys")
}

/// The password of the init admin when the config sets none.
pub const DEFAULT_INIT_ADMIN_PASSWORD: &str = "changeme";

fn default_init_admin_password() -> String {
  String::from(DEFAULT_INIT_ADMIN_PASSWORD)
}

fn default_init_admin_signing_key_name() -> String {
  String::from("init-admin")
}

fn default_init_admin_signing_key_expires() -> String {
  String::from("0")
}

/// How long a credential the config creates lasts
/// (`init_admin_signing_key_expires`), counted from its creation:
/// `None` for no expiry, given as `0` (or `never`), else the length
/// as a count with a unit: `s` seconds, `m` minutes, `h` hours, `d`
/// days, `w` weeks, `y` years of 365 days (`90d`, `12h`, `2w`). The
/// unit may be spelled out (`90 days`, `12 hours`). A count of zero
/// is no expiry too. Anything else is an error naming what was
/// expected, never a silent "never".
pub fn parse_expiry(
  value: &str,
) -> mogh_error::anyhow::Result<Option<std::time::Duration>> {
  use mogh_error::anyhow::{anyhow, bail};

  let value = value.trim();
  if value == "0" || value.eq_ignore_ascii_case("never") {
    return Ok(None);
  }
  let digits = value
    .find(|c: char| !c.is_ascii_digit())
    .unwrap_or(value.len());
  let (count, unit) = value.split_at(digits);
  let unit = unit.trim();
  let count: u64 = count.parse().map_err(|_| {
    anyhow!(
      "Invalid expiry '{value}': expected `0` for no expiry, or a \
      count with a unit, eg. `90d` (`s`, `m`, `h`, `d`, `w`, `y`)"
    )
  })?;
  let seconds_per_unit: u64 = match unit.to_ascii_lowercase().as_str()
  {
    "s" | "sec" | "secs" | "second" | "seconds" => 1,
    "m" | "min" | "mins" | "minute" | "minutes" => 60,
    "h" | "hr" | "hrs" | "hour" | "hours" => 60 * 60,
    "d" | "day" | "days" => 24 * 60 * 60,
    "w" | "week" | "weeks" => 7 * 24 * 60 * 60,
    "y" | "year" | "years" => 365 * 24 * 60 * 60,
    "" => bail!(
      "Invalid expiry '{value}': the unit is missing, eg. `90d` \
      (`s`, `m`, `h`, `d`, `w`, `y`), or `0` for no expiry"
    ),
    _ => bail!(
      "Invalid expiry '{value}': unknown unit '{unit}' (`s`, `m`, \
      `h`, `d`, `w`, `y`)"
    ),
  };
  if count == 0 {
    return Ok(None);
  }
  let seconds = count
    .checked_mul(seconds_per_unit)
    .ok_or_else(|| anyhow!("Invalid expiry '{value}': too long"))?;
  Ok(Some(std::time::Duration::from_secs(seconds)))
}

fn default_repo_cache_directory() -> String {
  String::from("/repo-cache")
}

/// The default `content_security_policy`: the policy mogh_ui's
/// README ("Content Security Policy") names, which the UI works
/// under, copied exactly.
pub const DEFAULT_CONTENT_SECURITY_POLICY: &str = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'";

fn default_content_security_policy() -> String {
  String::from(DEFAULT_CONTENT_SECURITY_POLICY)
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

fn default_jwt_ttl() -> Timelength {
  Timelength::OneDay
}

fn default_reauthentication_window_seconds() -> u64 {
  15 * 60
}

fn default_signed_request_timestamp_tolerance_ms() -> u64 {
  10_000
}

fn default_auth_rate_limit_max_attempts() -> u16 {
  5
}

fn default_auth_rate_limit_window_seconds() -> u64 {
  15
}

fn default_auth_login_start_limit() -> u32 {
  30
}

fn default_auth_login_start_window_seconds() -> u64 {
  60
}

fn default_header_read_timeout_secs() -> u64 {
  30
}

fn default_audit_log_retention_days() -> u32 {
  90
}

fn default_device_log_retention_cap() -> u32 {
  500
}

fn default_device_log_retention_days() -> u32 {
  90
}

fn default_checkpoint_retention() -> u32 {
  10
}

fn default_ssl_key_file() -> String {
  "/config/ssl/key.pem".to_string()
}

fn default_ssl_cert_file() -> String {
  "/config/ssl/cert.pem".to_string()
}

fn default_ui_directory() -> String {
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
      database: Default::default(),
      local_auth: Default::default(),
      init_admin_username: Default::default(),
      init_admin_password: default_init_admin_password(),
      init_admin_signing_key: Default::default(),
      init_admin_signing_key_name:
        default_init_admin_signing_key_name(),
      init_admin_signing_key_expires:
        default_init_admin_signing_key_expires(),
      init_admin_signing_key_cidr_whitelist: Default::default(),
      disable_user_registration: Default::default(),
      enable_new_users: Default::default(),
      lock_login_credentials_for: Default::default(),
      oidc: Default::default(),
      github_oauth: Default::default(),
      google_oauth: Default::default(),
      oidc_token_exchange: Default::default(),
      google_oauth_token_exchange: Default::default(),
      reauthentication_window_seconds:
        default_reauthentication_window_seconds(),
      signed_request_timestamp_tolerance_ms:
        default_signed_request_timestamp_tolerance_ms(),
      signed_request_post_quantum_signatures: Default::default(),
      auth_rate_limit_disabled: Default::default(),
      auth_rate_limit_max_attempts:
        default_auth_rate_limit_max_attempts(),
      auth_rate_limit_window_seconds:
        default_auth_rate_limit_window_seconds(),
      auth_login_start_limit: default_auth_login_start_limit(),
      auth_login_start_window_seconds:
        default_auth_login_start_window_seconds(),
      trusted_proxies: Default::default(),
      header_read_timeout_secs: default_header_read_timeout_secs(),
      cors_allowed_origins: Default::default(),
      cors_allow_credentials: Default::default(),
      session_allow_cross_site: Default::default(),
      content_security_policy: default_content_security_policy(),
      disable_implied_group_access: Default::default(),
      disable_user_implied_group_access: Default::default(),
      disable_device_implied_group_access: Default::default(),
      audit_read_dedupe_disabled: Default::default(),
      audit_log_retention_days: default_audit_log_retention_days(),
      device_log_retention_cap: default_device_log_retention_cap(),
      device_log_retention_days: default_device_log_retention_days(),
      default_checkpoint_retention: default_checkpoint_retention(),
      logging: Default::default(),
      pretty_startup_config: Default::default(),
      unsafe_unsanitized_startup_config: Default::default(),
      ssl_enabled: Default::default(),
      ssl_key_file: default_ssl_key_file(),
      ssl_cert_file: default_ssl_cert_file(),
      repo_cache_directory: default_repo_cache_directory(),
      key_directory: default_key_directory(),
      skip_first_key_creation: Default::default(),
      skip_base_policy_creation: Default::default(),
      ui_directory: default_ui_directory(),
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
      database: config.database.sanitized(),
      local_auth: config.local_auth,
      init_admin_username: config.init_admin_username,
      init_admin_password: empty_or_redacted(
        &config.init_admin_password,
      ),
      // A public key, shown as it is: whoever holds the private
      // key signs with it, the public key verifies only.
      init_admin_signing_key: config.init_admin_signing_key,
      init_admin_signing_key_name: config.init_admin_signing_key_name,
      init_admin_signing_key_expires: config
        .init_admin_signing_key_expires,
      init_admin_signing_key_cidr_whitelist: config
        .init_admin_signing_key_cidr_whitelist,
      disable_user_registration: config.disable_user_registration,
      enable_new_users: config.enable_new_users,
      lock_login_credentials_for: config.lock_login_credentials_for,
      oidc: config.oidc,
      github_oauth: config.github_oauth,
      google_oauth: config.google_oauth,
      oidc_token_exchange: config.oidc_token_exchange,
      google_oauth_token_exchange: config.google_oauth_token_exchange,
      // Public by nature: issuer urls, claim patterns, key sets.
      reauthentication_window_seconds: config
        .reauthentication_window_seconds,
      signed_request_timestamp_tolerance_ms: config
        .signed_request_timestamp_tolerance_ms,
      signed_request_post_quantum_signatures: config
        .signed_request_post_quantum_signatures,
      logging: super::logger::sanitized(&config.logging),
      pretty_startup_config: config.pretty_startup_config,
      unsafe_unsanitized_startup_config: config
        .unsafe_unsanitized_startup_config,
      auth_rate_limit_disabled: config.auth_rate_limit_disabled,
      auth_rate_limit_max_attempts: config
        .auth_rate_limit_max_attempts,
      auth_rate_limit_window_seconds: config
        .auth_rate_limit_window_seconds,
      auth_login_start_limit: config.auth_login_start_limit,
      auth_login_start_window_seconds: config
        .auth_login_start_window_seconds,
      trusted_proxies: config.trusted_proxies,
      header_read_timeout_secs: config.header_read_timeout_secs,
      cors_allowed_origins: config.cors_allowed_origins,
      cors_allow_credentials: config.cors_allow_credentials,
      session_allow_cross_site: config.session_allow_cross_site,
      content_security_policy: config.content_security_policy,
      disable_implied_group_access: config
        .disable_implied_group_access,
      disable_user_implied_group_access: config
        .disable_user_implied_group_access,
      disable_device_implied_group_access: config
        .disable_device_implied_group_access,
      audit_read_dedupe_disabled: config.audit_read_dedupe_disabled,
      audit_log_retention_days: config.audit_log_retention_days,
      device_log_retention_cap: config.device_log_retention_cap,
      device_log_retention_days: config.device_log_retention_days,
      default_checkpoint_retention: config
        .default_checkpoint_retention,
      ssl_enabled: config.ssl_enabled,
      ssl_key_file: config.ssl_key_file,
      ssl_cert_file: config.ssl_cert_file,
      repo_cache_directory: config.repo_cache_directory,
      key_directory: config.key_directory,
      skip_first_key_creation: config.skip_first_key_creation,
      skip_base_policy_creation: config.skip_base_policy_creation,
      ui_directory: config.ui_directory,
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DatabaseConfig {
  /// Postgres connection string, eg.
  /// `postgres://username:password@localhost:5432/cicada`. The
  /// password may also be given as a `password` query parameter;
  /// the startup log redacts both forms.
  ///
  /// The username / password can also be given
  /// using the dedicated fields.
  #[serde(default = "default_database_uri")]
  pub uri: String,
  /// Database user username.
  /// Overrides any username given in the uri.
  #[serde(default)]
  pub username: String,
  /// Database user password.
  /// Overrides any password given in the uri.
  #[serde(default)]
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
  /// on each connection as it opens), so no request holds a pooled
  /// connection indefinitely. `0` sets none, the server's own
  /// `statement_timeout` applies (Postgres' default: no limit),
  /// which is what a pooler dropping the option (PgBouncer) needs.
  /// The startup migrations run on a connection of their own
  /// without it, so a long one is never cancelled halfway.
  /// At most 2147483 (Postgres' limit, in milliseconds). Default:
  /// `60`.
  #[serde(default = "default_statement_timeout_secs")]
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

fn default_statement_timeout_secs() -> u64 {
  60
}

impl Default for DatabaseConfig {
  fn default() -> Self {
    Self {
      uri: default_database_uri(),
      username: Default::default(),
      password: Default::default(),
      db_name: default_database_db_name(),
      max_connections: default_database_max_connections(),
      statement_timeout_secs: default_statement_timeout_secs(),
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
  /// An invalid entry is an error, which stops `serve_app` before
  /// it binds (mogh_server also logs the policy in effect).
  fn trusted_proxies(
    &self,
  ) -> mogh_error::anyhow::Result<mogh_server::TrustedProxies> {
    mogh_server::TrustedProxies::from_config(&self.trusted_proxies)
  }
  fn header_read_timeout(&self) -> Option<std::time::Duration> {
    (self.header_read_timeout_secs != 0).then(|| {
      std::time::Duration::from_secs(self.header_read_timeout_secs)
    })
  }
  /// Empty sends no header.
  fn content_security_policy(&self) -> &str {
    &self.content_security_policy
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

  /// The login sessions keep mogh_server's idle expiry (3 minutes):
  /// a pending login step pins its session for longer itself (the
  /// round trip through a provider, a second factor), which the 60
  /// seconds Core used to set cut short for everything else.
  #[cfg(feature = "core")]
  #[test]
  fn login_sessions_keep_the_default_idle_expiry() {
    use mogh_server::session::SessionConfig as _;
    assert_eq!((&CoreConfig::default()).expiry_seconds(), 180);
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

  /// Every secret the startup log would show is redacted.
  #[test]
  fn core_config_sanitized_redacts_secrets() {
    let r = redacted();
    let mut config = CoreConfig {
      jwt_secret: String::from("jwt-secret"),
      init_admin_username: Some(String::from("admin")),
      init_admin_password: String::from("hunter2"),
      init_admin_signing_key: Some(String::from(
        "MCowBQYDK2VwAyEApublic",
      )),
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
    assert_eq!(
      sanitized.database.uri,
      format!("postgres://db:5432/cicada?password={r}")
    );
    assert_eq!(sanitized.database.password, r);
    // The init admin's name is no secret, its password is. Nor is
    // its signing key, a public key.
    assert_eq!(
      sanitized.init_admin_username.as_deref(),
      Some("admin")
    );
    assert_eq!(sanitized.init_admin_password, r);
    assert_eq!(
      sanitized.init_admin_signing_key.as_deref(),
      Some("MCowBQYDK2VwAyEApublic")
    );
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
    // Empty stays empty (not set).
    config.jwt_secret = String::new();
    assert_eq!(config.sanitized().jwt_secret, "");
  }

  /// `0` and `never` are no expiry, a count with a unit is that
  /// long, and anything else is refused by name: never read as
  /// "never".
  #[test]
  fn expiries_parse_as_documented() {
    use std::time::Duration;

    const DAY: u64 = 24 * 60 * 60;
    for value in ["0", " 0 ", "never", "Never", "0d", "0 days"] {
      assert_eq!(parse_expiry(value).unwrap(), None, "{value}");
    }
    for (value, seconds) in [
      ("90d", 90 * DAY),
      ("180d", 180 * DAY),
      ("1y", 365 * DAY),
      ("2w", 14 * DAY),
      ("12h", 12 * 60 * 60),
      ("30m", 30 * 60),
      ("45s", 45),
      (" 90 days ", 90 * DAY),
      ("12 hours", 12 * 60 * 60),
      ("1 Year", 365 * DAY),
    ] {
      assert_eq!(
        parse_expiry(value).unwrap(),
        Some(Duration::from_secs(seconds)),
        "{value}"
      );
    }
    for value in [
      "",
      "90",
      "d",
      "90x",
      "ninety days",
      "-1d",
      "1.5d",
      "99999999999999999999d",
      "99999999999999999y",
    ] {
      let e = parse_expiry(value).unwrap_err().to_string();
      assert!(e.starts_with("Invalid expiry"), "{value:?}: {e}");
    }
  }
}
