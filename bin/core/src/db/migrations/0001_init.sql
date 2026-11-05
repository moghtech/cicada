-- Cicada core schema.
--
-- Resource ids are UUIDv7 (time ordered), exposed over the API in
-- TypeID form (`fs_01m0grvwgbn2n1ewgh7scsdrec`), see
-- cicada_client::entities::typeid.
--
-- Recurring shapes:
--
-- * Archive-before-delete: a first delete stamps 'archived' (hiding
--   the row from normal queries), a second delete removes the row
--   for real. Names are only unique among the living (partial
--   unique indexes), so an archived row never blocks creating (or
--   restoring) one with its name.
-- * Encrypted data envelopes: wrapped DEK + ciphertext in four
--   columns (`*_key`, `*_key_nonce`, `*_data`, `*_data_nonce`),
--   all-or-none by CHECK where the envelope is optional.
-- * Trigram indexes (`*_trgm`): name searches, ie the `terms` filter
--   on every List* endpoint (one `name ILIKE $n` clause per term;
--   `ILIKE ALL(array)` is not indexable) and the Search endpoint's
--   substring + similarity matching, cannot use btree indexes.
--   Trigram GIN indexes serve both, except where another index
--   narrows a listing first (a user's api / signing keys).
--   pg_trgm is a trusted contrib extension, bundled in
--   the standard postgres images and available on managed
--   providers.
--
-- This migration needs PostgreSQL 15+ (NULLS NOT DISTINCT on
-- logs_read_dedupe; the key-chain walk's CYCLE clause needs 14).
-- Installing pg_trgm needs CREATE on the database (its owner has it).

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Encryption keys: the master keys data envelopes are wrapped
-- under. Kinds by where the key material lives: 'Memory' (entered
-- on each startup, never stored), 'Disk' (a key file on the Core
-- host, at 'path'), 'Database' (in the row itself, in 'key'),
-- 'External' (in a KMS reached through a key provider: the
-- connection + credential, below, whose kind decides the store),
-- and 'Split' (split into shares, one per part: another key, each
-- share envelope encrypted under its part, encryption_key_parts
-- below).
-- An External key only carries its location on that provider in
-- 'key' (the OvhKms-wrapped blob, the Barbican secret ref, the
-- Vault KV path) plus the OvhKms service key id.
CREATE TABLE encryption_keys (
  id                      UUID PRIMARY KEY,
  name                    TEXT NOT NULL,
  kind                    TEXT NOT NULL CHECK (kind IN
    ('Memory', 'Disk', 'Database', 'External', 'Split')),
  -- The AEAD cipher the key encrypts with. Each ciphertext records
  -- its own cipher in a format marker, so data written under
  -- another one still decrypts. Changing it re-encrypts everything
  -- under the key with the new cipher, row by row
  -- (encryption::conversion).
  cipher                  TEXT NOT NULL DEFAULT 'XChaCha20Poly1305'
    CHECK (cipher IN ('XChaCha20Poly1305', 'Aes256Gcm')),
  -- Whether a re-encryption under `cipher` is unfinished: set by
  -- an update changing the cipher (and by one sending the same
  -- cipher again while set, which runs the re-encryption again),
  -- cleared by the run that leaves nothing under the key on another
  -- cipher. Sending the key's cipher again while it is clear does
  -- nothing. While set, the key's entity counts what is left
  -- (`unconverted_items`), a scan of everything under the key that
  -- its reads are spared otherwise. Data moved onto the key later
  -- keeps its own cipher (a rotation only rewraps the data key)
  -- without setting it: the next re-encryption converts it.
  cipher_pending          BOOLEAN NOT NULL DEFAULT FALSE,
  key                     TEXT,
  -- A random value (base64url) and its encryption under the key, no
  -- associated data: every load checks the key material against it.
  -- A change of the cipher encrypts it again with the new one, both
  -- blobs checked against the loaded key first
  -- (encryption::conversion).
  verification            TEXT NOT NULL,
  verification_encrypted  TEXT NOT NULL,
  verification_nonce      TEXT NOT NULL,
  -- Disk kind: path to the base64 encoded key file on the Core host.
  path                    TEXT,
  -- External kind: the key provider holding the connection and
  -- credential (FK added below providers, which references
  -- this table for its bootstrap key). Exactly the External kind
  -- carries one.
  provider                UUID,
  CONSTRAINT encryption_keys_provider_by_kind CHECK (
    (kind = 'External') = (provider IS NOT NULL)
  ),
  -- External keys on an OvhKms provider: the remote service key
  -- id (UUID) wrapping the master key. Per key, so several keys on
  -- one provider can be wrapped by different service keys.
  -- External keys on a Cicada provider: the remote encryption key
  -- (id or name) whose WrapKey wrapped the master key.
  key_id                  TEXT,
  -- A Split key's material is its parts' shares
  -- (encryption_key_parts): no key, file or location of its own.
  CONSTRAINT encryption_keys_split_fields CHECK (
    kind <> 'Split' OR (key IS NULL AND path IS NULL AND key_id IS NULL)
  ),
  -- The key used for newly encrypted data when none is picked
  -- explicitly. At most one key holds the flag (partial unique
  -- index below); when none does, default selection falls back to
  -- the most recently created active key. Archiving clears it.
  is_default              BOOLEAN NOT NULL DEFAULT FALSE,
  -- The app key: the key app secrets (the secrets a login reads:
  -- users' TOTP secrets and stored login providers' client secrets)
  -- rest under. Any kind (a Memory key is the operator's call:
  -- after a restart TOTP only passes with a recovery code, and
  -- stored login providers are disabled, until it is initialized).
  -- Choosing a key moves every app secret onto it. At most one key
  -- holds the flag (partial unique index below); when none does,
  -- new app secrets fall back to the default key if it loads by
  -- itself (encryption_key_self_loading below), else the newest
  -- active key that does. Archiving clears it.
  is_app                  BOOLEAN NOT NULL DEFAULT FALSE,
  -- Whether this key serves the WrapKey / UnwrapKey api: other
  -- Cicada Cores (Cicada key providers) wrap their master keys
  -- under it, this Core acting as their KMS. Any enabled user may
  -- call the api naming a flagged key (each call is audited); only
  -- an admin sets or unsets the flag. Any number of keys may
  -- hold it, and it survives the archive (wrap / unwrap refuse an
  -- archived key, and resume on restore).
  is_kms                  BOOLEAN NOT NULL DEFAULT FALSE,
  -- Archive-before-delete. A key can only be archived while no
  -- active item references it, and is not loaded until restored.
  -- Archived items keep referencing it (the RESTRICT foreign keys
  -- hold its purge until they are purged) and cannot be restored
  -- before it is.
  archived                TIMESTAMPTZ,
  -- Archiving clears both flags in the same statement; this keeps a
  -- flag write that raced the archive off the archived row.
  CONSTRAINT encryption_keys_flags_active CHECK (
    archived IS NULL OR NOT (is_default OR is_app)
  ),
  created_at              TIMESTAMPTZ NOT NULL,
  updated_at              TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX encryption_keys_name_active
  ON encryption_keys (name) WHERE archived IS NULL;
CREATE UNIQUE INDEX encryption_keys_single_default
  ON encryption_keys (is_default) WHERE is_default;
CREATE UNIQUE INDEX encryption_keys_single_app
  ON encryption_keys (is_app) WHERE is_app;
CREATE INDEX encryption_keys_provider
  ON encryption_keys(provider) WHERE provider IS NOT NULL;
CREATE INDEX encryption_keys_name_trgm
  ON encryption_keys USING GIN (name gin_trgm_ops);

-- Providers: the connections to external systems — the endpoint
-- and one credential — that encryption keys, secret mappings and
-- filesystems are served through. The kind decides the system and
-- what it serves: OvhKms (encryption keys), Barbican and Vault
-- (encryption keys, secrets), Cicada (encryption keys, secrets,
-- filesystems: another Cicada Core), Git (filesystems). One
-- credential serves any number of keys, mappings and filesystems
-- on the provider (so a rotation that creates a new key against
-- the same KMS, or a credential rotation, touches one row); the
-- write api refuses linking a resource the kind does not serve.
--
-- The credential is stored one of three ways: as files on the Core
-- host referenced by path (token_path / certificate_path), inline
-- in the credential envelope, encrypted under a bootstrap key of
-- any kind, or not at all when the provider logs in with a
-- workload identity (jwt_path). With a local (Memory / Disk)
-- bootstrap key a host disk breach yields no credential and no
-- master key material; a Database one leaves a database breach
-- enough. An External bootstrap key chains this provider behind
-- another (key -> provider -> bootstrap key -> ...), loaded lazily;
-- the chain must end at a non-External key, so a loop is refused
-- (ensure_acyclic_key_chain below).
CREATE TABLE providers (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  -- OvhKms: an OVHcloud KMS domain. Barbican: an OpenStack Key
  -- Manager. Vault: a Vault / OpenBao. Cicada: another Cicada Core
  -- (as a KMS through its WrapKey / UnwrapKey api, see
  -- encryption_keys.is_kms; as a secret source; as a filesystem
  -- source). Git: a git host.
  kind            TEXT NOT NULL CHECK (kind IN
    ('OvhKms', 'Barbican', 'Vault', 'Cicada', 'Git')),
  -- Git: the base https URL repositories are appended to (or a
  -- local path prefix, for tests). Cicada: the remote Core's base
  -- URL. The others: the service's REST endpoint.
  endpoint        TEXT NOT NULL,
  -- Barbican: the Keystone identity endpoint.
  -- OvhKms: the OAuth2 token endpoint a service account logs in at
  -- (with credential_id; NULL: https://www.ovh.com/auth/oauth2/token).
  auth_endpoint   TEXT,
  -- OvhKms: the KMS (okms) domain id (UUID), part of the API path.
  -- Fixed at creation: the wrapped blobs are bound to the domain.
  kms_id          TEXT,
  -- Barbican: the Keystone application credential id (UUID).
  -- Vault: the AppRole role id (optional; the credential then
  -- holds the secret id).
  -- OvhKms: the OAuth2 client id of a service account (optional;
  -- the credential then holds the client secret, exchanged for
  -- short-lived access tokens at auth_endpoint).
  -- Cicada: the remote api key (K_.._K; the credential then holds
  -- its secret S_.._S). NULL = the credential is the private key of
  -- a signing key of the remote user, or (jwt_path) a workload
  -- identity token exchanged at the remote.
  -- Always NULL for Git.
  credential_id   TEXT,
  -- Vault: the namespace (sent as X-Vault-Namespace with every
  -- request, the login included), the path the KV v2 engine is
  -- mounted at (NULL: the first segment of a key's or mapping's
  -- path names the mount) and the auth method's mount, auth/
  -- included, of the AppRole login (credential_id; NULL:
  -- auth/approle) or the JWT login (jwt_path; NULL:
  -- auth/kubernetes). Written without surrounding slashes or
  -- whitespace, as the write api takes them.
  namespace       TEXT,
  kv_mount        TEXT,
  auth_mount      TEXT,
  -- Vault: the role of the JWT login (with jwt_path).
  role            TEXT,
  CONSTRAINT providers_vault_settings CHECK (
    (kind = 'Vault' OR (
      namespace IS NULL AND kv_mount IS NULL AND auth_mount IS NULL
      AND role IS NULL
    ))
    AND namespace ~ '^[^/[:space:]](.*[^/[:space:]])?$'
    AND kv_mount ~ '^[^/[:space:]](.*[^/[:space:]])?$'
    AND auth_mount ~ '^auth/[^/[:space:]](.*[^/[:space:]])?$'
  ),
  -- Barbican: Keystone's federated login (with jwt_path): the
  -- identity provider and protocol ids the token is presented
  -- under, and the project the Keystone token is scoped to.
  federation_idp       TEXT,
  federation_protocol  TEXT,
  project_id           TEXT,
  CONSTRAINT providers_barbican_federation CHECK (
    kind = 'Barbican' OR (
      federation_idp IS NULL AND federation_protocol IS NULL
      AND project_id IS NULL
    )
  ),
  -- The workload identity token file on the Core host: a JWT the
  -- platform issues and rotates (a projected Kubernetes service
  -- account token, a SPIFFE JWT-SVID). Vault logs in with it at
  -- auth_mount as role, a Cicada provider exchanges it at the
  -- remote Core's /auth/token, Barbican presents it to Keystone's
  -- federated login. Nothing is stored and no credential file is
  -- read: exclusive with the credential (below).
  jwt_path             TEXT,
  CONSTRAINT providers_jwt_kind CHECK (
    jwt_path IS NULL OR kind IN ('Vault', 'Cicada', 'Barbican')
  ),
  -- Credential files on the Core host: the bearer token / AppRole
  -- secret id / application credential secret / Cicada api secret
  -- or signing key / git https token, and for OvhKms the mTLS
  -- access certificate PEM (with its private key appended, or in
  -- its own file).
  token_path            TEXT,
  certificate_path      TEXT,
  certificate_key_path  TEXT,
  -- The connection extras only some kinds take (the write api
  -- refuses them elsewhere; this keeps hand writes honest).
  CONSTRAINT providers_kind_extras CHECK (
    (kms_id IS NULL OR kind = 'OvhKms')
    AND ((certificate_path IS NULL AND certificate_key_path IS NULL)
      OR kind = 'OvhKms')
    AND (auth_endpoint IS NULL OR kind IN ('Barbican', 'OvhKms'))
    AND (credential_id IS NULL OR kind <> 'Git')
  ),
  -- The bootstrap key the inline credential is encrypted under,
  -- plus the credential envelope. The plaintext is a JSON
  -- object holding the parts the kind uses: {"token": ...} and/or
  -- {"certificate": ...} (the OvhKms mTLS certificate PEM with its
  -- private key appended).
  encryption_key  UUID
    REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  credential_key         TEXT,
  credential_key_nonce   TEXT,
  credential_data        TEXT,
  credential_data_nonce  TEXT,
  CONSTRAINT providers_credential_envelope CHECK (
    (
      encryption_key IS NULL
      AND credential_key IS NULL
      AND credential_key_nonce IS NULL
      AND credential_data IS NULL
      AND credential_data_nonce IS NULL
    ) OR (
      credential_key IS NOT NULL
      AND credential_key_nonce IS NOT NULL
      AND credential_data IS NOT NULL
      AND credential_data_nonce IS NOT NULL
      AND encryption_key IS NOT NULL
    )
  ),
  -- A workload identity holds no credential: one source or the
  -- other (enforced by the write api, kept honest here).
  CONSTRAINT providers_jwt_exclusive CHECK (
    jwt_path IS NULL OR (
      credential_data IS NULL AND token_path IS NULL
      AND certificate_path IS NULL AND certificate_key_path IS NULL
    )
  ),
  -- Every kind but a git host (public repositories need none)
  -- holds a credential or a workload identity.
  CONSTRAINT providers_credential_required CHECK (
    kind = 'Git'
    OR credential_data IS NOT NULL
    OR token_path IS NOT NULL
    OR certificate_path IS NOT NULL
    OR jwt_path IS NOT NULL
  ),
  -- Secrets served through the provider: how long fetched values
  -- are served from the Core memory cache before being fetched
  -- again, in seconds.
  cache_ttl_secs  BIGINT NOT NULL DEFAULT 120
    CONSTRAINT providers_cache_ttl_nonneg
    CHECK (cache_ttl_secs >= 0),
  -- Filesystems synced from the provider: seconds between
  -- automatic syncs (0 = manual Refresh only; at most 100 years,
  -- keeping the poller's interval arithmetic in range), and when
  -- the automatic sync last ran (schedules the next one; per-repo
  -- outcomes land on the filesystems).
  poll_interval_secs  BIGINT NOT NULL DEFAULT 300
    CONSTRAINT providers_poll_interval_range
    CHECK (poll_interval_secs BETWEEN 0 AND 3153600000),
  last_sync       TIMESTAMPTZ,
  -- Archive-before-delete. A provider can only be archived while
  -- no active encryption key lives on it (an archived provider
  -- would leave them unloadable); archived keys keep referencing
  -- it (FK RESTRICT on the purge) and cannot be restored until
  -- the provider is. Archiving suspends the mappings' resolution
  -- but keeps their claims, and stops syncing but KEEPS the
  -- filesystems' source config; the purge cascades the mappings
  -- away and releases the sources.
  archived        TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX providers_name_active
  ON providers (name) WHERE archived IS NULL;
CREATE INDEX providers_name_trgm
  ON providers USING GIN (name gin_trgm_ops);
CREATE INDEX providers_encryption_key
  ON providers(encryption_key)
  WHERE encryption_key IS NOT NULL;

ALTER TABLE encryption_keys
  ADD CONSTRAINT encryption_keys_provider_fkey
  FOREIGN KEY (provider) REFERENCES providers(id)
  ON DELETE RESTRICT;

-- The shares of Split keys: one row per part, holding the part's
-- share of the Split key's master key (the master is the XOR of
-- every share), envelope encrypted under the part. The row id is
-- the share's associated data (with a domain prefix,
-- encryption::split). The part column is `encryption_key`, the key
-- the envelope rests under, like every other envelope holder: the
-- rotations move a share onto another key (which then is the part),
-- the cipher conversions re-encrypt it, and
-- refuse_archived_encryption_key guards it. A re-split replaces
-- every row of the key at once, in one transaction, so a load
-- reading them in one statement sees one generation.
CREATE TABLE encryption_key_parts (
  id                UUID PRIMARY KEY,
  -- The Split key the share belongs to: its shares go with its
  -- purge.
  split_key         UUID NOT NULL REFERENCES encryption_keys(id)
    ON DELETE CASCADE,
  -- The order the parts are listed in.
  position          SMALLINT NOT NULL,
  -- The part: the key the share rests under. It cannot be purged
  -- while a Split key (archived ones included) holds a share under
  -- it, nor archived while an active one does
  -- (ENCRYPTION_KEY_IN_USE).
  encryption_key    UUID NOT NULL REFERENCES encryption_keys(id)
    ON DELETE RESTRICT,
  share_key         TEXT NOT NULL,
  share_key_nonce   TEXT NOT NULL,
  share_data        TEXT NOT NULL,
  share_data_nonce  TEXT NOT NULL,
  CONSTRAINT encryption_key_parts_position
    UNIQUE (split_key, position),
  -- Two shares under one key would give that key the two of them:
  -- the split would hold one part fewer than it shows.
  CONSTRAINT encryption_key_parts_distinct
    UNIQUE (split_key, encryption_key),
  CONSTRAINT encryption_key_parts_not_self
    CHECK (encryption_key <> split_key)
);

CREATE INDEX encryption_key_parts_part
  ON encryption_key_parts (encryption_key);

-- Which key loads through which, any state: a key loads through its
-- provider's bootstrap key, and a Split key through each of its
-- parts. The edges every walk of the load chains follows, forward
-- (encryption_key_chain below) and backward (the keys loading
-- through a key: query::encryption_key_part::dependent_keys).
CREATE VIEW encryption_key_edges AS
  SELECT k.id AS from_key, p.encryption_key AS to_key
  FROM encryption_keys k
  JOIN providers p ON p.id = k.provider
  WHERE p.encryption_key IS NOT NULL
  UNION ALL
  SELECT kp.split_key, kp.encryption_key
  FROM encryption_key_parts kp;

-- The load chain from a key, any state: every key its load goes
-- through. That is the key and its provider, then its provider's
-- bootstrap key and that key's provider, and so on, and for a Split
-- key each of its parts and theirs: a tree, where a key reached by
-- two paths is listed twice (callers ask EXISTS or take one row). A
-- repeated key on a path ends it as its `is_cycle` row. The one walk
-- behind the loop trigger (ensure_acyclic_key_chain below),
-- encryption_key_self_loading, the login secret guards, and the
-- write handlers' pre-checks (key_chain_reaches_provider,
-- key_chain_reaches_key).
CREATE FUNCTION encryption_key_chain(start_key UUID)
RETURNS TABLE (key_id UUID, provider_id UUID, is_cycle BOOLEAN)
LANGUAGE sql STABLE AS $$
  WITH RECURSIVE chain AS (
    SELECT k.id, k.provider FROM encryption_keys k
    WHERE k.id = start_key
    UNION ALL
    SELECT k.id, k.provider FROM chain c
    JOIN encryption_key_edges e ON e.from_key = c.id
    JOIN encryption_keys k ON k.id = e.to_key
  ) CYCLE id SET is_cycle USING visited
  SELECT c.id, c.provider, c.is_cycle FROM chain c
$$;

-- Whether the key loads by itself, without an operator: no key on
-- its load chain (the key itself included, a Split key's parts and
-- theirs too) is a Memory key (entered after every restart) or
-- archived (never loaded), and the chain does not loop. The fallback for new app secrets when no app key
-- is chosen only picks such a key.
CREATE FUNCTION encryption_key_self_loading(id UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM encryption_keys WHERE encryption_keys.id = $1)
    AND NOT EXISTS (
      SELECT 1 FROM encryption_key_chain($1) c
      JOIN encryption_keys k ON k.id = c.key_id
      WHERE c.is_cycle OR k.kind = 'Memory' OR k.archived IS NOT NULL
    )
$$;

-- The cipher an envelope layer was encrypted with, told by its
-- nonce: 24 bytes for XChaCha20-Poly1305, 12 for AES-256-GCM, both
-- stored base64url (32 / 16 characters). The ciphertext's format
-- marker names the cipher too, but it heads the ciphertext, which
-- for a file lives out of line (TOAST): reading it would fetch a
-- chunk of every row, where the nonce is a short column of the row
-- itself. NULL for no nonce, or one of no known cipher's length. A
-- new cipher sharing a nonce length with another one needs the
-- marker instead. The cipher re-encryption's listings and counts
-- (query::conversion) read it.
CREATE FUNCTION nonce_cipher(nonce TEXT)
RETURNS TEXT
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
  SELECT CASE length(nonce)
    WHEN 32 THEN 'XChaCha20Poly1305'
    WHEN 16 THEN 'Aes256Gcm'
  END
$$;

-- An External key loads through its provider's credential, which
-- loads through the provider's bootstrap key, which may itself be
-- External: key -> provider -> bootstrap key -> ... A Split key
-- loads through each of its parts. Every path must end at a key
-- loading on its own. A loop would load through itself and wait on
-- its own load forever, so no write may close one.
--
-- On the key and provider tables only an update can: a new row has
-- nothing pointing at it yet. A share row can on an insert too: a
-- re-split inserts the shares of a key that exists. Any loop a
-- write closes passes through the written row, so the walk starts
-- there (a key from itself, a provider from its new bootstrap key, a
-- share from its Split key) and any repeat is the new loop. Archived
-- rows are walked too, so a restore can never bring a loop back.
--
-- The advisory lock ('KeyChain' in ASCII) serializes the check
-- against every other edge change until commit. Under READ
-- COMMITTED (the isolation Core runs at) each statement of this
-- (volatile) function reads a fresh snapshot, taken after the lock,
-- so two crossing changes (each closing half of a loop) can't both
-- pass: the second sees the first's commit.
CREATE FUNCTION ensure_acyclic_key_chain() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  start_key UUID;
  looped TEXT;
BEGIN
  PERFORM pg_advisory_xact_lock(5432881855913355630);
  IF TG_TABLE_NAME = 'encryption_keys' THEN
    start_key := NEW.id;
  ELSIF TG_TABLE_NAME = 'encryption_key_parts' THEN
    start_key := NEW.split_key;
  ELSE
    start_key := NEW.encryption_key;
  END IF;
  SELECT k.name INTO looped FROM encryption_key_chain(start_key) c
  JOIN encryption_keys k ON k.id = c.key_id
  WHERE c.is_cycle LIMIT 1;
  IF looped IS NOT NULL THEN
    RAISE EXCEPTION 'Encryption key ''%'' would load through itself: '
      'its load chain (key -> provider -> bootstrap key -> ..., a '
      'Split key -> each part -> ...) must end at keys loading on '
      'their own', looped
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'encryption_key_chain_acyclic';
  END IF;
  RETURN NULL;
END $$;

CREATE TRIGGER encryption_keys_acyclic_chain
  AFTER UPDATE OF provider ON encryption_keys
  FOR EACH ROW WHEN (NEW.provider IS DISTINCT FROM OLD.provider)
  EXECUTE FUNCTION ensure_acyclic_key_chain();
CREATE TRIGGER providers_acyclic_chain
  AFTER UPDATE OF encryption_key ON providers
  FOR EACH ROW WHEN (
    NEW.encryption_key IS NOT NULL
    AND NEW.encryption_key IS DISTINCT FROM OLD.encryption_key
  )
  EXECUTE FUNCTION ensure_acyclic_key_chain();
CREATE TRIGGER encryption_key_parts_acyclic_chain
  AFTER INSERT OR UPDATE OF encryption_key ON encryption_key_parts
  FOR EACH ROW EXECUTE FUNCTION ensure_acyclic_key_chain();

-- Whether every group of a principal or a policy falls within the
-- managed groups `managed` of an identity capability: named, or
-- below a prefix entry ('<prefix>/*', the groups named
-- '<prefix>/...' at any depth, never '<prefix>' itself). A row of
-- no group falls within none: the capability on every group alone
-- reaches it, and that case binds NULL instead of calling this.
-- The listings' filters, see permission::within for the same rule
-- on one principal.
CREATE FUNCTION within_groups(groups TEXT[], managed TEXT[])
RETURNS BOOLEAN LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
  SELECT cardinality(groups) > 0 AND NOT EXISTS (
    SELECT 1 FROM unnest(groups) AS g
    WHERE NOT EXISTS (
      SELECT 1 FROM unnest(managed) AS m
      WHERE m = g
         OR (length(m) > 2 AND right(m, 2) = '/*'
             AND starts_with(g, left(m, -1))
             AND length(g) > length(m) - 1)
    )
  )
$$;

CREATE TABLE users (
  id                 UUID PRIMARY KEY,
  username           TEXT NOT NULL UNIQUE,
  avatar             TEXT NOT NULL DEFAULT '',
  enabled            BOOLEAN NOT NULL DEFAULT FALSE,
  -- Password hash. Empty string means password login is not set up.
  password           TEXT NOT NULL DEFAULT '',
  passkey            JSONB,
  -- The TOTP secret, an app secret: envelope encrypted under the
  -- app key (see encryption_keys.is_app; it follows the flag) with
  -- the user id as associated data. All NULL: TOTP is not set up.
  totp_encryption_key UUID
    REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  totp_key           TEXT,
  totp_key_nonce     TEXT,
  totp_data          TEXT,
  totp_data_nonce    TEXT,
  -- The bcrypt hashes of the TOTP recovery codes not used yet: set
  -- by every enrollment (which shows the codes once), one removed
  -- per recovery login, emptied on unenrollment.
  totp_recovery_codes TEXT[] NOT NULL DEFAULT '{}',
  -- Whether an external login (OIDC / GitHub / Google, token
  -- exchange, the Vault api's jwt login) skips the second factor the
  -- user enrolled, leaving it to the provider. On by default. A user
  -- who turns it off in their profile completes the second factor
  -- after a provider login, and token exchange refuses them (it
  -- cannot ask for the second factor).
  external_skip_2fa  BOOLEAN NOT NULL DEFAULT TRUE,
  groups             TEXT[] NOT NULL DEFAULT '{}',
  -- Root: every capability on everything, and the powers no
  -- capability grants (acting on other admins, login providers and
  -- trusted issuers, host paths, the app key, the kms flag, the
  -- supporter key).
  admin              BOOLEAN NOT NULL DEFAULT FALSE,
  -- Source ip whitelist (CIDR ranges / bare ips) enforced on every
  -- login and api call of the user. Empty means all ips allowed.
  cidr_whitelist     TEXT[] NOT NULL DEFAULT '{}',
  -- Set on the user of a workload identity rule (trusted_issuers
  -- below): the auth ids of the trusted issuer and of its rule.
  -- Such a user only ever acts through the short lived tokens its
  -- workloads get by token exchange, with the groups of the rule,
  -- applied on every exchange. It never holds a login credential of
  -- its own, which would outlive the rule, and is never an admin:
  -- the policies naming its groups grant its access.
  workload_issuer    TEXT,
  workload_rule      TEXT,
  -- The subject (`sub`) of the latest token exchanged for the
  -- user: which repository / run / service account used it last.
  workload_subject   TEXT NOT NULL DEFAULT '',
  -- Ended login sessions: a session jwt issued before this time is
  -- refused (401, uncounted), but the one whose SHA-256 (hex) is
  -- `sessions_kept`. Set by a change of how the user logs in
  -- (password, 2FA, an unlinked login: the session making it is
  -- kept) and by EndUserSessions (none kept). NULL: none ended.
  sessions_valid_after TIMESTAMPTZ,
  sessions_kept      TEXT NOT NULL DEFAULT '',
  created_at         TIMESTAMPTZ NOT NULL,
  updated_at         TIMESTAMPTZ NOT NULL,
  CONSTRAINT users_workload CHECK (
    (workload_issuer IS NULL AND workload_rule IS NULL)
    OR (
      workload_issuer IS NOT NULL
      AND workload_rule IS NOT NULL
      AND NOT admin
      AND password = ''
      AND passkey IS NULL
      AND totp_encryption_key IS NULL
    )
  ),
  CONSTRAINT users_totp_envelope CHECK (
    (
      totp_encryption_key IS NULL
      AND totp_key IS NULL
      AND totp_key_nonce IS NULL
      AND totp_data IS NULL
      AND totp_data_nonce IS NULL
    ) OR (
      totp_encryption_key IS NOT NULL
      AND totp_key IS NOT NULL
      AND totp_key_nonce IS NOT NULL
      AND totp_data IS NOT NULL
      AND totp_data_nonce IS NOT NULL
    )
  )
);

CREATE INDEX users_username_trgm
  ON users USING GIN (username gin_trgm_ops);
-- One user per workload identity rule.
CREATE UNIQUE INDEX users_workload_rule
  ON users (workload_issuer, workload_rule)
  WHERE workload_issuer IS NOT NULL;
CREATE INDEX users_totp_encryption_key
  ON users (totp_encryption_key)
  WHERE totp_encryption_key IS NOT NULL;

-- A user's link to their identity at an external login provider.
-- External ids are only unique per provider, so the link is keyed
-- by (provider_id, external_id): the same id issued by another
-- provider must never find this user.
CREATE TABLE external_logins (
  id           UUID PRIMARY KEY,
  user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  -- The login provider's auth id: login_providers.provider_id for
  -- a stored provider, or the reserved id ('oidc' / 'github' /
  -- 'google') of one from the Core config. No foreign key for the
  -- latter's sake; deleting a stored provider deletes its links in
  -- the same transaction.
  provider_id  TEXT NOT NULL,
  -- The provider's kind when the link was made (display only).
  kind         TEXT NOT NULL CHECK (kind IN ('Oidc', 'Github', 'Google')),
  external_id  TEXT NOT NULL,
  -- The groups this link mapped onto the user (OIDC group
  -- mapping): the reported groups this link put into users.groups
  -- (a reported group the user already held otherwise is not
  -- recorded, and so never taken away). They are taken away again
  -- by the next login once the provider stops reporting them, by an
  -- unlink, or by the provider's deletion, without touching what
  -- was granted inside Cicada or through another link.
  groups       TEXT[] NOT NULL DEFAULT '{}',
  created_at   TIMESTAMPTZ NOT NULL,
  updated_at   TIMESTAMPTZ NOT NULL,
  UNIQUE (user_id, provider_id),
  UNIQUE (provider_id, external_id)
);

-- External login providers (OIDC / Github / Google) managed over
-- the auth api by admins, next to the ones configured in the
-- Core config (which are never stored here). The auth server owns
-- the shape of the configuration, so it is stored as it arrives
-- (config, the kind tagged ExternalLoginProviderConfig json) with
-- one exception: the client secret is blanked out of the json and
-- stored envelope encrypted, an app secret: under the app key (see
-- encryption_keys.is_app; it follows the flag, there is no per
-- provider key choice). A provider without a client secret (a
-- public OIDC client) holds no envelope and no key.
CREATE TABLE login_providers (
  id                     UUID PRIMARY KEY,
  -- The id the auth server generated for the provider, stored on
  -- the users' links (external_logins.provider_id). Never reused,
  -- and unlike the slug never changes.
  provider_id            TEXT NOT NULL UNIQUE,
  name                   TEXT NOT NULL,
  -- The part of the provider's login / callback urls naming it
  -- (/auth/external/{slug}/callback): lowercase letters, digits and
  -- single hyphens, unique among the providers (the auth server also
  -- checks it against the ones from the Core config), defaulting to
  -- the name. The users' links carry provider_id, never the slug, so
  -- it can change (which changes the redirect URI to register).
  slug                   TEXT NOT NULL,
  registration_disabled  BOOLEAN NOT NULL DEFAULT FALSE,
  config                 JSONB NOT NULL
    CHECK (config->>'kind' IN ('Oidc', 'Github', 'Google')),
  -- The auth server's TokenExchangeConfig json: whether tokens the
  -- provider issues can be exchanged for a Cicada token (RFC 8693).
  -- '{}' is its default, disabled.
  token_exchange         JSONB NOT NULL DEFAULT '{}',
  encryption_key         UUID
    REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  credential_key         TEXT,
  credential_key_nonce   TEXT,
  credential_data        TEXT,
  credential_data_nonce  TEXT,
  CONSTRAINT login_providers_credential_envelope CHECK (
    (
      encryption_key IS NULL
      AND credential_key IS NULL
      AND credential_key_nonce IS NULL
      AND credential_data IS NULL
      AND credential_data_nonce IS NULL
    ) OR (
      encryption_key IS NOT NULL
      AND credential_key IS NOT NULL
      AND credential_key_nonce IS NOT NULL
      AND credential_data IS NOT NULL
      AND credential_data_nonce IS NOT NULL
    )
  ),
  created_at             TIMESTAMPTZ NOT NULL,
  updated_at             TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX login_providers_slug ON login_providers(slug);
CREATE INDEX login_providers_encryption_key
  ON login_providers(encryption_key)
  WHERE encryption_key IS NOT NULL;

-- Token issuers trusted for workload identity, managed over the
-- auth api by admins, next to the ones configured in the
-- Core config (which are never stored here). Machines exchange the
-- token their platform issues them (a CI job's OIDC token, a
-- Kubernetes service account token) for a short lived Cicada token;
-- the issuer's rules decide which tokens are accepted, and each
-- rule acts as its own user (users.workload_issuer / workload_rule).
-- The auth server owns the shape, so the whole TrustedIssuer is
-- stored as it arrives (config json) with one exception: the
-- reviewer credential of a TokenReview issuer (the bearer token
-- Core presents to the cluster's TokenReview API) is blanked out
-- of the json and stored envelope encrypted, an app secret: under
-- the app key (see encryption_keys.is_app; it follows the flag,
-- there is no per issuer key choice), like a login provider's
-- client secret. Everything else about an issuer is public:
-- issuer url, audiences, claim patterns and verification keys.
-- An issuer without a reviewer credential (every other keys
-- source, and TokenReview through a device) holds no envelope
-- and no key.
CREATE TABLE trusted_issuers (
  id                     UUID PRIMARY KEY,
  -- The id the auth server generated for the issuer, stored on the
  -- users of its rules. Never reused.
  issuer_id              TEXT NOT NULL UNIQUE,
  config                 JSONB NOT NULL,
  encryption_key         UUID
    REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  credential_key         TEXT,
  credential_key_nonce   TEXT,
  credential_data        TEXT,
  credential_data_nonce  TEXT,
  CONSTRAINT trusted_issuers_credential_envelope CHECK (
    (
      encryption_key IS NULL
      AND credential_key IS NULL
      AND credential_key_nonce IS NULL
      AND credential_data IS NULL
      AND credential_data_nonce IS NULL
    ) OR (
      encryption_key IS NOT NULL
      AND credential_key IS NOT NULL
      AND credential_key_nonce IS NOT NULL
      AND credential_data IS NOT NULL
      AND credential_data_nonce IS NOT NULL
    )
  ),
  created_at             TIMESTAMPTZ NOT NULL,
  updated_at             TIMESTAMPTZ NOT NULL
);

CREATE INDEX trusted_issuers_encryption_key
  ON trusted_issuers(encryption_key)
  WHERE encryption_key IS NOT NULL;

CREATE TABLE api_keys (
  id          UUID PRIMARY KEY,
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name        TEXT NOT NULL DEFAULT '',
  key         TEXT NOT NULL UNIQUE,
  -- The bcrypt hash of the key's secret (the secret itself is
  -- never stored).
  secret      TEXT NOT NULL,
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  expires_at  TIMESTAMPTZ,
  -- Source ip whitelist for requests using this key (on top of the
  -- owning user's). Empty means all ips allowed.
  cidr_whitelist TEXT[] NOT NULL DEFAULT '{}',
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL,
  UNIQUE (user_id, name)
);

-- No trigram index on name: the one name search (the `terms`
-- filter of a user's key listing) is narrowed by user_id first,
-- through the (user_id, name) unique index, and Search does not
-- cover api keys, so the planner could never choose one. The same
-- holds for signing_keys.

-- Short lived tokens minted from api keys (the write api's
-- CreateApiToken, and the Vault compatible API's AppRole login). A
-- token acts as its key's user (api_keys.user_id): it carries the
-- key holder's permissions until `expires_at`, is renewable up to
-- `max_expires_at`, and is revoked by deleting the row (also
-- covered by the parent key / user cascades). Only the sha256 hash
-- of the token string is stored.
CREATE TABLE api_tokens (
  id              UUID PRIMARY KEY,
  api_key_id      UUID NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,
  name            TEXT NOT NULL DEFAULT '',
  token_hash      TEXT NOT NULL UNIQUE,
  expires_at      TIMESTAMPTZ NOT NULL,
  max_expires_at  TIMESTAMPTZ NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL
);

CREATE INDEX api_tokens_api_key ON api_tokens(api_key_id);
-- Serves the lazy purge of expired rows on mint.
CREATE INDEX api_tokens_expires ON api_tokens(expires_at);

-- Key pairs users authenticate requests with (mogh_auth signing
-- keys): the user keeps the private key and signs each request (an
-- Ed25519 signature, X-API-SIGNATURE, over the host, method, path
-- and query, timestamp, nonce and body of the request); Core
-- stores the public key and verifies the signature with it alone,
-- holding no key of its own which could sign for the user. The
-- same rules as api_keys: the owner's names unique, enabled,
-- expiry, a source ip whitelist on top of the user's. No secret is
-- stored.
CREATE TABLE signing_keys (
  id          UUID PRIMARY KEY,
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  -- Base64 spki der, canonical (the form the request handshake
  -- produces). Unique here and, through credential_public_keys,
  -- across every credential kind.
  public_key  TEXT NOT NULL UNIQUE,
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  expires_at  TIMESTAMPTZ,
  -- Source ip whitelist for requests signed with this key (on top
  -- of the owning user's). Empty means all ips allowed.
  cidr_whitelist TEXT[] NOT NULL DEFAULT '{}',
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL,
  UNIQUE (user_id, name)
);

CREATE TABLE devices (
  id          UUID PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  enabled     BOOLEAN NOT NULL DEFAULT FALSE,
  groups      TEXT[] NOT NULL DEFAULT '{}',
  -- Liveness: when the device was last seen. With a websocket, its
  -- last inbound frame (flushed periodically while connected and at
  -- connect / disconnect); without one, its latest signed http
  -- request (throttled). Telemetry, not config: see the
  -- devices_updated_at trigger.
  last_seen_at TIMESTAMPTZ,
  -- Source ip whitelist (CIDR ranges / bare ips) enforced on every
  -- request of the device. Empty means all ips allowed.
  cidr_whitelist TEXT[] NOT NULL DEFAULT '{}',
  -- How long each of the device's public keys authenticates after
  -- its created_at, in seconds. 0: never expires. The write layer
  -- keeps nonzero values at an hour or more.
  key_max_age_secs BIGINT NOT NULL DEFAULT 0
    CONSTRAINT devices_key_max_age_nonneg CHECK (key_max_age_secs >= 0),
  -- When key_max_age_secs last changed: a key's expiry counts from
  -- the later of its created_at and this, so a change never
  -- expires a key at once (and gives an expired one a fresh
  -- lifetime).
  key_max_age_set_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- Ephemeral devices: Core deletes the device once it has not been
  -- seen for this long (no websocket, no signed request), given in
  -- seconds, counted from the later of last_seen_at / created at
  -- and Core's own start. A disabled device is not deleted.
  -- If '0', will not delete after any amount of time.
  -- The write layer keeps nonzero values at ten minutes or more,
  -- past a healthy device's longest reconnect gap.
  delete_after_disconnect_secs BIGINT NOT NULL DEFAULT 0
    CONSTRAINT devices_delete_after_disconnect_nonneg
      CHECK (delete_after_disconnect_secs >= 0),
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX devices_name_trgm
  ON devices USING GIN (name gin_trgm_ops);

-- The public keys a device authenticates with: a request signed by
-- any of them is the device. A key belongs to exactly one device
-- (the primary key), which the auth lookup and the one-connection-
-- per-device websocket registry rely on. A device holds more than
-- one key only transiently: a periphery rotating its key pair adds
-- the new public key (signed with the old), switches, then retires
-- the old (signed with the new); an admin can also stage a
-- replacement. The device write layer keeps at least one key per
-- device. Read together with the device row as an aggregated
-- `public_keys` json column (db/query/device.rs).
CREATE TABLE device_public_keys (
  public_key  TEXT PRIMARY KEY,
  device_id   UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  created_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX device_public_keys_device_id
  ON device_public_keys (device_id);

CREATE TABLE onboarding_keys (
  id          UUID PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  -- An onboarding key is one of two kinds, see the CHECK below.
  --
  -- A key pair: the device signs its onboarding request with the
  -- private key, and Core finds the key by this public key.
  public_key  TEXT UNIQUE,
  -- Or is bound to a trusted issuer rule: the device presents a token
  -- its platform issued it (eg. a Kubernetes service account
  -- token) instead of a signature. Core verifies the token through
  -- the trusted issuer `issuer_id` names (the issuer's id on the
  -- auth api, the trusted_issuers row's issuer_id) and matches
  -- it against the issuer's rule `rule_id`; the key bound to that
  -- rule is the key the token onboards with. At most one key per
  -- rule (the UNIQUE below), so a matched rule names exactly one
  -- key.
  issuer_id   TEXT,
  rule_id     TEXT,
  CONSTRAINT onboarding_keys_credential CHECK (
    (public_key IS NOT NULL AND issuer_id IS NULL AND rule_id IS NULL)
    OR (public_key IS NULL AND issuer_id IS NOT NULL
        AND rule_id IS NOT NULL)
  ),
  CONSTRAINT onboarding_keys_issuer_rule_key UNIQUE (issuer_id, rule_id),
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  groups      TEXT[] NOT NULL DEFAULT '{}',
  expires_at  TIMESTAMPTZ,
  -- Source ip whitelist (CIDR ranges / bare ips) enforced on every
  -- request presenting the key. Empty means all ips allowed.
  cidr_whitelist TEXT[] NOT NULL DEFAULT '{}',
  -- The key_max_age_secs of the devices it onboards.
  device_key_max_age_secs BIGINT NOT NULL DEFAULT 0
    CONSTRAINT onboarding_keys_device_key_max_age_nonneg
      CHECK (device_key_max_age_secs >= 0),
  -- The delete_after_disconnect_secs of the devices it onboards.
  device_delete_after_disconnect_secs BIGINT NOT NULL DEFAULT 0
    CONSTRAINT onboarding_keys_device_delete_after_disconnect_nonneg
      CHECK (device_delete_after_disconnect_secs >= 0),
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX onboarding_keys_name_trgm
  ON onboarding_keys USING GIN (name gin_trgm_ops);

-- Single-use credentials restoring one device's access when its
-- own key no longer authenticates: a request signed with one
-- (RecoverDevice) replaces the device's public keys with the new
-- key it carries and sets consumed_at, in one transaction. Only
-- the public key is stored. Deleted with their device.
CREATE TABLE recovery_keys (
  id          UUID PRIMARY KEY,
  device_id   UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  public_key  TEXT NOT NULL UNIQUE,
  expires_at  TIMESTAMPTZ,
  consumed_at TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX recovery_keys_device_id ON recovery_keys (device_id);

-- Every public key a credential signs requests with, whatever its
-- table (device_public_keys, onboarding_keys, recovery_keys,
-- signing_keys). A signed request names its signer by public key
-- alone, and its X-API-TYPE (which picks the table) is not covered
-- by the signature: one key must never belong to two credentials,
-- or a captured request could be replayed as the other one within
-- the timestamp tolerance. Kept by the triggers below; the primary
-- key refuses a second holder (409 in db/sql.rs). Row triggers do
-- not fire on TRUNCATE: truncate this table with the others.
CREATE TABLE credential_public_keys (
  public_key  TEXT PRIMARY KEY,
  kind        TEXT NOT NULL CONSTRAINT credential_public_keys_kind
    CHECK (kind IN
      ('Device', 'OnboardingKey', 'RecoveryKey', 'SigningKey'))
);

-- Registers NEW.public_key for the credential kind TG_ARGV[0], and
-- releases OLD.public_key. An AFTER row trigger: a statement's own
-- conflict (a key held by another row of the same table) fails on
-- that table's constraint first.
CREATE FUNCTION register_credential_public_key() RETURNS trigger
LANGUAGE plpgsql AS
$$
BEGIN
  -- An onboarding key bound to a trusted issuer rule holds no
  -- public key (NULL): nothing to register or release.
  IF TG_OP IN ('UPDATE', 'DELETE') AND OLD.public_key IS NOT NULL THEN
    DELETE FROM credential_public_keys
      WHERE public_key = OLD.public_key AND kind = TG_ARGV[0];
  END IF;
  IF TG_OP IN ('INSERT', 'UPDATE') AND NEW.public_key IS NOT NULL THEN
    INSERT INTO credential_public_keys (public_key, kind)
      VALUES (NEW.public_key, TG_ARGV[0]);
  END IF;
  RETURN NULL;
END
$$;

CREATE TRIGGER device_public_keys_registry
  AFTER INSERT OR DELETE OR UPDATE OF public_key ON device_public_keys
  FOR EACH ROW EXECUTE FUNCTION register_credential_public_key('Device');
CREATE TRIGGER onboarding_keys_registry
  AFTER INSERT OR DELETE OR UPDATE OF public_key ON onboarding_keys
  FOR EACH ROW
  EXECUTE FUNCTION register_credential_public_key('OnboardingKey');
CREATE TRIGGER recovery_keys_registry
  AFTER INSERT OR DELETE OR UPDATE OF public_key ON recovery_keys
  FOR EACH ROW
  EXECUTE FUNCTION register_credential_public_key('RecoveryKey');
CREATE TRIGGER signing_keys_registry
  AFTER INSERT OR DELETE OR UPDATE OF public_key ON signing_keys
  FOR EACH ROW
  EXECUTE FUNCTION register_credential_public_key('SigningKey');

-- The hook run log: one row per change hook run attempt a device
-- reported (ReportHookRun), listed on its device page
-- (ListHookRuns, under device:read). The text fields come from the
-- device as its periphery redacts them for its own log lines (the
-- hook label and the action never carry credentials), cut to
-- server-side bounds at record time (db/query/hook_run.rs). Rows
-- are immutable and die with their device (ephemeral devices
-- churn); each insert cuts the device's log to the
-- device_log_retention_cap newest rows, and the audit retention
-- task backstops that cap and drops rows older than
-- device_log_retention_days.
CREATE TABLE hook_runs (
  id            UUID PRIMARY KEY,
  device_id     UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  -- The hook, as the device's config spells it with credentials
  -- redacted (the spec `mounts|action=target|...`).
  hook          TEXT NOT NULL,
  -- What the action did, one line, eg. 'container restart app'.
  action        TEXT NOT NULL,
  -- What reported the change: a sync pass that wrote different
  -- bytes (Sync), or a change event Core pushed for a FUSE mount,
  -- which writes nothing (Event).
  trigger       TEXT NOT NULL
    CHECK (trigger IN ('Sync', 'Event')),
  -- The changed mounts the hook ran for: their names and, in
  -- parallel, their mountpoints; the environments of those mounts,
  -- deduped.
  mounts        TEXT[] NOT NULL,
  mountpoints   TEXT[] NOT NULL,
  environments  TEXT[] NOT NULL,
  -- Which attempt at this change the run was (1-based): a failed
  -- run is retried with backoff until max_attempts (the hook's
  -- retries plus the first run).
  attempt       INTEGER NOT NULL,
  max_attempts  INTEGER NOT NULL,
  duration_ms   BIGINT NOT NULL,
  -- What the run failed with, NULL on success: what the
  -- ListHookRuns failed filter splits on.
  error         TEXT,
  -- What the action reported while it ran (an exec's output, an
  -- http response's status and body start, the containers acted
  -- on), NULL when it reported nothing.
  output        TEXT,
  created_at    TIMESTAMPTZ NOT NULL,
  updated_at    TIMESTAMPTZ NOT NULL
);

-- The device page's listing (a device's runs, newest first) and the
-- per-device cap prune.
CREATE INDEX hook_runs_device
  ON hook_runs (device_id, created_at DESC);
-- The age prune's walk, oldest first, like logs_created_at.
CREATE INDEX hook_runs_created_at ON hook_runs (created_at);

-- Filesystems sourced from a provider (a git host, or another
-- Cicada Core) are populated by materialized sync. Each sourced
-- filesystem names its own repository (plus ref / subfolder) or
-- remote filesystem in its source columns, so one credential
-- serves any number of them. Core reconciles the source tree into
-- ordinary node rows — encrypted at rest, interpolation-eligible
-- — so devices and every existing subsystem see plain nodes. The
-- source is the source of truth: node-tree writes on sourced
-- filesystems are rejected, deletions at the source archive nodes,
-- and no checkpoints are written (the source already is the
-- history).
CREATE TABLE filesystems (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  -- The filesystem-wide encryption key. Every file on the
  -- filesystem encrypts under it. Resolved to the default key at
  -- creation; NULL only when no encryption key existed yet, in
  -- which case the first file write pins the then-default.
  -- Changing it rotates every node onto the new key (nodes whose
  -- own key still differs are an unfinished rotation, surfaced as
  -- the derived unrotated_nodes count).
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  checkpointing   TEXT NOT NULL DEFAULT 'Enabled'
    CHECK (checkpointing IN ('Enabled', 'Disabled')),
  interpolation   TEXT NOT NULL DEFAULT 'Brackets'
    CHECK (interpolation IN ('Brackets', 'CurlyBrackets', 'EnvVar', 'Disabled')),
  -- The source, for filesystems populated from a filesystem
  -- provider: `provider IS NOT NULL` means sourced; provider and
  -- repo are set together (checked below); the sync status
  -- columns are read-only through the API.
  provider        UUID REFERENCES providers(id) ON DELETE RESTRICT,
  -- Git: the repository path on the provider, appended to its
  -- endpoint to form the clone URL. Eg. 'org/configs' on
  -- 'https://github.com'. Cicada: the remote filesystem, by id
  -- (fs_..) or name.
  repo            TEXT,
  -- Git: the branch / tag synced from. NULL = the remote HEAD.
  -- Always NULL for Cicada sources.
  git_ref         TEXT,
  -- The source subfolder this filesystem materializes, or a single
  -- file (materialized as the only file at the filesystem root).
  -- '' = the source root.
  subpath         TEXT NOT NULL DEFAULT '',
  -- Cicada sources only: the remote environments (ids or paths, in
  -- order, later wins) the remote Core renders the files with. Empty
  -- = raw: files sync as stored templates and interpolate locally.
  -- Only Cicada sources may set it; the provider kind lives on
  -- providers (a CHECK cannot read it), so the write api
  -- enforces that. This CHECK keeps it off local filesystems and
  -- ref-pinned sources, and makes every source-clearing statement
  -- reset it.
  source_environments TEXT[] NOT NULL DEFAULT '{}',
  CONSTRAINT filesystems_source_environments CHECK (
    cardinality(source_environments) = 0
    OR (provider IS NOT NULL AND git_ref IS NULL)
  ),
  -- The last successful sync, for change detection. Git: the
  -- commit. Cicada: an opaque sync stamp (tree digest, remote
  -- filesystem id, and for rendered sources the remote
  -- environments' fingerprint).
  synced_commit   TEXT,
  last_sync       TIMESTAMPTZ,
  last_error      TEXT,
  CONSTRAINT filesystems_source_pair CHECK (
    (provider IS NULL AND repo IS NULL)
    OR (provider IS NOT NULL AND repo IS NOT NULL AND repo <> '')
  ),
  -- Archive-before-delete: a first delete stamps this (hiding the
  -- row from normal queries), a second delete removes the row for
  -- real.
  archived        TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL
);

-- Names only need to be unique among the living, so an archived
-- filesystem never blocks creating (or restoring) one with its name.
CREATE UNIQUE INDEX filesystems_name_active
  ON filesystems(name) WHERE archived IS NULL;

CREATE INDEX filesystems_name_trgm
  ON filesystems USING GIN (name gin_trgm_ops);

-- Serves the RESTRICT FK check on key purge, the in-use check,
-- and the rotation listings.
CREATE INDEX filesystems_encryption_key
  ON filesystems(encryption_key)
  WHERE encryption_key IS NOT NULL;

-- Serves the provider's sourced-filesystems listing, the sync
-- engine's source enumeration, and the purge release.
CREATE INDEX filesystems_provider ON filesystems(provider)
  WHERE provider IS NOT NULL;

CREATE TABLE nodes (
  id              UUID PRIMARY KEY,
  filesystem      UUID NOT NULL REFERENCES filesystems(id) ON DELETE CASCADE,
  inode           BIGINT NOT NULL,
  -- Parent INODE number (not a node id). The root inode (1) has no row;
  -- inode allocation for real nodes starts at 2.
  parent          BIGINT NOT NULL DEFAULT 1,
  name            TEXT NOT NULL,
  -- The unix mode a device applies: the permission bits and
  -- setuid / setgid / sticky, at most 0o7777 (4095) as the write api
  -- takes it. A value out of the range is refused here rather than
  -- wrapped or masked when read.
  perm            INTEGER
    CONSTRAINT nodes_perm_range CHECK (perm BETWEEN 0 AND 4095),
  kind            TEXT NOT NULL DEFAULT 'Folder'
    CHECK (kind IN ('Folder', 'File')),
  checkpointing   TEXT NOT NULL DEFAULT 'Inherit'
    CHECK (checkpointing IN ('Inherit', 'Enabled', 'Disabled')),
  interpolation   TEXT NOT NULL DEFAULT 'Inherit'
    CHECK (interpolation IN ('Inherit', 'Brackets', 'CurlyBrackets', 'EnvVar', 'Disabled')),
  -- The key the node's data is currently wrapped under — the
  -- filesystem's key, except mid key-rotation: it exists per node
  -- only so a partial rotation can be finished (each straggler
  -- still names the key that decrypts it). Not directly settable
  -- over the API.
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  -- Encrypted data envelope: wrapped DEK + ciphertext. All or none.
  data_key         TEXT,
  data_key_nonce   TEXT,
  data_data        TEXT,
  data_data_nonce  TEXT,
  -- The source version marker of a synced node's data, written by
  -- the filesystem provider reconciler: diffs compare markers
  -- instead of decrypting file contents. Git blob ids and rendered
  -- Cicada markers are content addressed (equal marker, equal
  -- content); other Cicada markers name one remote node version
  -- (node id + update stamp: a marker match means no remote write
  -- moved the stamp in between). NULL on hand-managed nodes.
  synced_oid      TEXT,
  -- The plaintext byte length of the data envelope: 0 for folders
  -- (and dataless files). Maintained by every data write, so
  -- listings and attribute reads size files without decrypting.
  -- Key rotations re-wrap the envelope without changing the
  -- plaintext and leave it alone.
  size            BIGINT NOT NULL DEFAULT 0,
  -- Archive-before-delete, see filesystems.archived. Archiving a
  -- folder stamps its whole subtree.
  archived        TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  UNIQUE (filesystem, inode),
  CONSTRAINT nodes_data_envelope CHECK (
    (data_key IS NULL) = (data_data IS NULL)
    AND (data_key IS NULL) = (data_key_nonce IS NULL)
    AND (data_key IS NULL) = (data_data_nonce IS NULL)
  ),
  -- A data envelope always names the key that decrypts it, and a
  -- key is only ever pinned together with one. Only files hold
  -- data.
  CONSTRAINT nodes_data_keyed CHECK (
    (encryption_key IS NULL) = (data_key IS NULL)
  ),
  CONSTRAINT nodes_data_on_files CHECK (data_key IS NULL OR kind = 'File')
);

CREATE INDEX nodes_fs_parent ON nodes(filesystem, parent);

-- Sibling names only collide among active nodes; archived subtrees
-- keep their names without blocking new nodes (inodes stay unique
-- across both, so restore never re-allocates them).
CREATE UNIQUE INDEX nodes_fs_parent_name_active
  ON nodes(filesystem, parent, name) WHERE archived IS NULL;

CREATE INDEX nodes_name_trgm
  ON nodes USING GIN (name gin_trgm_ops);

-- Serves the RESTRICT FK check on key purge, the in-use check,
-- and the rotation listings.
CREATE INDEX nodes_encryption_key
  ON nodes(encryption_key)
  WHERE encryption_key IS NOT NULL;

-- The per-filesystem `unrotated_nodes` count (nodes holding data
-- under a key other than the filesystem's) and the
-- filesystem-wide rotation listing: index-only, instead of a heap
-- fetch per node for every listed filesystem. The count reads the
-- two ranges below and above the filesystem's key, which hold just
-- the unrotated nodes (db/query/filesystem.rs). The predicate names
-- the key, not the envelope (the same rows, by nodes_data_keyed):
-- data_data changes on every content write, and a predicate column
-- would make all of them non-HOT updates touching every index on
-- the table.
CREATE INDEX nodes_fs_key
  ON nodes(filesystem, encryption_key)
  WHERE encryption_key IS NOT NULL;

-- The node archive listing orders by archive time, newest first:
-- a backward scan here (ascending, every archive lands on the
-- rightmost leaf, which splits by fillfactor instead of 50/50, cf.
-- logs_created_at).
CREATE INDEX nodes_archived
  ON nodes(archived)
  WHERE archived IS NOT NULL;

-- The dashboard file count (GetCounts.files): active files per
-- filesystem, either instance-wide or across the caller's granted
-- filesystems. Nodes is the largest table on a busy instance, and
-- without this every home page load walks each filesystem's whole
-- tree (nodes_fs_parent, or a sequential scan) to throw the
-- folders and the archived subtrees away again.
CREATE INDEX nodes_active_files
  ON nodes (filesystem)
  WHERE archived IS NULL AND kind = 'File';

-- Inode allocation, one UPSERT per create with no MAX(inode) race:
-- a counter row per filesystem allocates atomically and never
-- reuses the inode of a purged node.
CREATE TABLE inode_counters (
  filesystem  UUID PRIMARY KEY
    REFERENCES filesystems(id) ON DELETE CASCADE,
  -- The most recently allocated inode. Allocation starts at 2 —
  -- the root inode 1 has no row.
  last_inode  BIGINT NOT NULL
);

-- Secret environments: the container secrets live in — to secrets
-- what filesystems are to nodes. The environment holds the
-- environment-wide encryption key and, through the mappings below,
-- the external sources its unresolved names fall back to. A read
-- layers the requested environments (later ones win) into the
-- secret map; within one environment, local secrets resolve first,
-- then its mappings in position order (first match wins).
--
-- Environments form a tree: a child inherits its ancestors (a read
-- of `app/prod` layers `app` first, then `app/prod`), and is
-- addressed everywhere by its path. Grants flow up, never down: a
-- policy granting `app/prod` reads what it inherits, one granting
-- `app` does not reach `app/prod`.
CREATE TABLE environments (
  id              UUID PRIMARY KEY,
  -- The leaf name, unique among active siblings (through `path`).
  -- Validated at the api boundary (names.rs): a single
  -- path component (not empty, not `.` / `..`, no `/` or NUL),
  -- without the separators of the environment list / spec grammars.
  name            TEXT NOT NULL,
  -- The parent environment, NULL for a root. RESTRICT: a parent
  -- is purged only once its children are gone (the api refuses
  -- the delete first). An active environment has only active
  -- ancestors: archiving refuses active children, restoring
  -- refuses an archived parent.
  parent          UUID REFERENCES environments(id) ON DELETE RESTRICT,
  -- The ancestor names joined by `/`, root first (`app/prod`, a
  -- root's is its name). Materialized: rewritten for the whole
  -- subtree (archived rows included, so a restore is consistent)
  -- on rename, reparent and restore, in the same transaction.
  -- Interpolation requests, mounts, the Vault compatible api and
  -- the terraform provider address environments by path.
  path            TEXT NOT NULL,
  description     TEXT NOT NULL DEFAULT '',
  -- The environment-wide encryption key: every secret in the
  -- environment encrypts under it. Resolved to the default key at
  -- creation; NULL only when no encryption key existed yet, in
  -- which case the first secret write pins the then-default.
  -- Changing it rotates every secret onto the new key (secrets
  -- whose own key still differs are an unfinished rotation,
  -- surfaced as the derived unrotated_secrets count).
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  -- Archive-before-delete, see filesystems.archived. An archived
  -- environment stops resolving (interpolation and the Vault API
  -- skip it); its secrets stay put for restore.
  archived        TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  CONSTRAINT environments_not_own_parent
    CHECK (parent IS NULL OR parent <> id)
);

-- Paths only unique among active environments (sibling-scoped
-- names, since the path carries the parent's), so an archived
-- environment never blocks creating (or restoring) one at its path.
CREATE UNIQUE INDEX environments_path_active
  ON environments(path) WHERE archived IS NULL;
CREATE INDEX environments_path_trgm
  ON environments USING GIN (path gin_trgm_ops);
CREATE INDEX environments_parent
  ON environments(parent) WHERE parent IS NOT NULL;
CREATE INDEX environments_encryption_key
  ON environments(encryption_key)
  WHERE encryption_key IS NOT NULL;

CREATE TABLE secrets (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  -- The environment this secret belongs to. The same name can
  -- exist in multiple environments. A read layers the requested
  -- environments (later ones win) into the secret map.
  environment     UUID NOT NULL
    REFERENCES environments(id) ON DELETE CASCADE,
  description     TEXT NOT NULL DEFAULT '',
  -- The key the secret's data is currently wrapped under — the
  -- environment's key, except mid key-rotation: it exists per
  -- secret only so a partial rotation can be finished (each
  -- straggler still names the key that decrypts it). Not directly
  -- settable over the API.
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  data_key         TEXT,
  data_key_nonce   TEXT,
  data_data        TEXT,
  data_data_nonce  TEXT,
  -- Archive-before-delete, see filesystems.archived.
  archived        TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  CONSTRAINT secrets_data_envelope CHECK (
    (data_key IS NULL) = (data_data IS NULL)
    AND (data_key IS NULL) = (data_key_nonce IS NULL)
    AND (data_key IS NULL) = (data_data_nonce IS NULL)
  ),
  -- A data envelope always names the key that decrypts it, and a
  -- key is only ever pinned together with one.
  CONSTRAINT secrets_data_keyed CHECK (
    (encryption_key IS NULL) = (data_key IS NULL)
  )
);

-- Environment-scoped listings, the FK cascade, and the lookups by
-- name that cover archived secrets too (versioned Vault reads,
-- metadata reads, undelete / destroy), which the partial unique
-- index below cannot serve.
CREATE INDEX secrets_environment_name ON secrets(environment, name);

-- (name, environment) only unique among active secrets, so archived
-- secrets never block creating (or restoring) one with their name.
CREATE UNIQUE INDEX secrets_name_environment_active
  ON secrets(name, environment) WHERE archived IS NULL;

CREATE INDEX secrets_name_trgm
  ON secrets USING GIN (name gin_trgm_ops);

-- Serves the RESTRICT FK check on key purge, the in-use check,
-- and the rotation listings.
CREATE INDEX secrets_encryption_key
  ON secrets(encryption_key)
  WHERE encryption_key IS NOT NULL;

-- The per-environment `unrotated_secrets` count and the
-- environment-wide rotation listing, cf. nodes_fs_key (the
-- predicate names the key, keeping value writes HOT).
CREATE INDEX secrets_env_key
  ON secrets(environment, encryption_key)
  WHERE encryption_key IS NOT NULL;

-- The secret archive listing orders by archive time, cf.
-- nodes_archived.
CREATE INDEX secrets_archived
  ON secrets(archived)
  WHERE archived IS NOT NULL;

CREATE TABLE checkpoints (
  id              UUID PRIMARY KEY,
  -- Polymorphic target: exactly one of node_id / secret_id is set.
  node_id         UUID REFERENCES nodes(id) ON DELETE CASCADE,
  secret_id       UUID REFERENCES secrets(id) ON DELETE CASCADE,
  name            TEXT NOT NULL DEFAULT '',
  description     TEXT NOT NULL DEFAULT '',
  -- Monotonic version number within the target's chain, allocated
  -- by the assign_checkpoint_version trigger below. A secret's chain
  -- is its complete value history (every create / value update
  -- writes one), so the numbering gives each secret KV v2 style
  -- versions, served by the Vault compatible API (`/vault/v1`). A
  -- node's chain holds only the writes its checkpointing mode (or
  -- the request's `checkpoint` override) kept; sourced filesystems
  -- write none.
  version         INTEGER NOT NULL,
  -- The data envelope (its own, with the checkpoint's id as
  -- associated data) and the key it is wrapped under. Cleared,
  -- with the key, on a destroyed version's tombstone.
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  data_key         TEXT,
  data_key_nonce   TEXT,
  data_data        TEXT,
  data_data_nonce  TEXT,
  -- Set when the Vault compatible API destroys the version
  -- (`destroy/`): the row stays as a tombstone, so the version keeps
  -- its number and shows in the secret's KV metadata as destroyed,
  -- like on Vault, while its data (and with it the hold on its
  -- encryption key) is gone for good. Tombstones serve the Vault
  -- version reads and metadata only: the native checkpoint reads,
  -- listings, updates and deletes leave them out, and purging the
  -- target removes them with the rest of its chain. Never the
  -- target's newest checkpoint (destroy refuses the current
  -- version).
  destroyed_at    TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  CONSTRAINT checkpoints_one_target
    CHECK ((node_id IS NULL) <> (secret_id IS NULL)),
  -- A live checkpoint holds its whole envelope and key, a tombstone
  -- none of it.
  CONSTRAINT checkpoints_destroyed_no_data CHECK (
    CASE WHEN destroyed_at IS NULL
      THEN num_nulls(encryption_key, data_key, data_key_nonce,
        data_data, data_data_nonce) = 0
      ELSE num_nonnulls(encryption_key, data_key, data_key_nonce,
        data_data, data_data_nonce) = 0
    END
  )
);

-- The target indexes: each secret's and each node's checkpoint
-- chain, by version. Versions are unique within a chain, and
-- stable: deleting a checkpoint must never renumber the ones after
-- it (Vault clients cache version numbers), so the trigger below
-- only ever counts up from the current MAX (destroyed versions'
-- tombstones included). The native deletes and Vault destroy refuse
-- a target's newest checkpoint, so the MAX never rewinds either;
-- only purging the target drops it.
--
-- Every read of one target's chain walks them. The trigger numbers
-- a chain in the order its checkpoints are written, so the version
-- order is the creation order. list_checkpoints sorts its default
-- (newest first) by version, so no created_at index is needed.
-- Partial: a row has one target, and the other target's index
-- would take a NULL entry for it (on the table every data write
-- grows).
CREATE UNIQUE INDEX checkpoints_secret_version
  ON checkpoints(secret_id, version) WHERE secret_id IS NOT NULL;
CREATE UNIQUE INDEX checkpoints_node_version
  ON checkpoints(node_id, version) WHERE node_id IS NOT NULL;

-- No trigram index on name: ListCheckpoints lists one target's
-- checkpoints, which the target index narrows before the terms
-- filter, and nothing searches checkpoint names across targets.

-- Serves the RESTRICT FK check on key purge, the in-use check,
-- and the rotation listings — checkpoints is the table that grows
-- with every data write.
CREATE INDEX checkpoints_encryption_key
  ON checkpoints(encryption_key);

-- Allocates the next version on insert (unless the insert set one).
-- The target's parent row is locked first, serializing checkpoint
-- inserts per target so MAX(version) + 1 cannot race a concurrent
-- insert for the same target.
CREATE FUNCTION assign_checkpoint_version() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.version IS NOT NULL THEN
    RETURN NEW;
  END IF;
  IF NEW.secret_id IS NOT NULL THEN
    PERFORM 1 FROM secrets WHERE id = NEW.secret_id FOR UPDATE;
    SELECT COALESCE(MAX(version), 0) + 1 INTO NEW.version
    FROM checkpoints WHERE secret_id = NEW.secret_id;
  ELSE
    PERFORM 1 FROM nodes WHERE id = NEW.node_id FOR UPDATE;
    SELECT COALESCE(MAX(version), 0) + 1 INTO NEW.version
    FROM checkpoints WHERE node_id = NEW.node_id;
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER checkpoints_assign_version
  BEFORE INSERT ON checkpoints
  FOR EACH ROW EXECUTE FUNCTION assign_checkpoint_version();

-- Roles: named sets of capabilities policies grant on their
-- scopes. The built-in roles are rows too (`builtin`), granted by
-- their name, which no custom role takes. Core writes each one's
-- built-in definition at startup while `auto_update` holds; editing
-- one clears it until a reset. A custom role is granted by its id
-- and holds capabilities alone, never other roles.
CREATE TABLE roles (
  id            UUID PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE,
  description   TEXT NOT NULL DEFAULT '',
  -- By `area:verb` name, in catalog order. A built-in role's are
  -- flattened from its includes.
  capabilities  TEXT[] NOT NULL DEFAULT '{}',
  builtin       BOOLEAN NOT NULL DEFAULT FALSE,
  auto_update   BOOLEAN NOT NULL DEFAULT FALSE,
  created_at    TIMESTAMPTZ NOT NULL,
  updated_at    TIMESTAMPTZ NOT NULL,
  CONSTRAINT roles_auto_update_builtin CHECK (builtin OR NOT auto_update)
);

CREATE TABLE policies (
  id                UUID PRIMARY KEY,
  name              TEXT NOT NULL UNIQUE,
  enabled           BOOLEAN NOT NULL DEFAULT TRUE,
  -- The groups the policy applies to; '{*}' applies it to every
  -- user.
  groups            TEXT[] NOT NULL DEFAULT '{}',
  -- The capabilities granted besides the roles', by `area:verb`
  -- name. Each applies to the scope of its kind below.
  capabilities      TEXT[] NOT NULL DEFAULT '{}',
  -- Every filesystem (current and future) instead of the ones listed
  -- in policy_filesystems below, which is empty then: the api writes
  -- it as `filesystems = ["*"]`.
  all_filesystems   BOOLEAN NOT NULL DEFAULT FALSE,
  -- Likewise for environments, over policy_environments.
  all_environments  BOOLEAN NOT NULL DEFAULT FALSE,
  -- Likewise for encryption keys, over policy_encryption_keys.
  all_encryption_keys BOOLEAN NOT NULL DEFAULT FALSE,
  -- Likewise for providers, over policy_providers.
  all_providers     BOOLEAN NOT NULL DEFAULT FALSE,
  -- The groups the device, onboarding key and user capabilities
  -- apply within (a principal whose groups all fall within them);
  -- '{*}' for every group.
  managed_groups    TEXT[] NOT NULL DEFAULT '{}',
  created_at        TIMESTAMPTZ NOT NULL,
  updated_at        TIMESTAMPTZ NOT NULL
);

CREATE INDEX policies_name_trgm
  ON policies USING GIN (name gin_trgm_ops);
-- Group overlap (groups && $1) in the policy listings' filters.
-- The per-request grants query cannot use it: its everyone-rule
-- (a CASE around the overlap) defeats the GIN planner, and the
-- planner prefers the seq scan on a table this small anyway.
CREATE INDEX policies_groups
  ON policies USING GIN (groups);

CREATE TABLE policy_filesystems (
  policy_id       UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  filesystem_id   UUID NOT NULL REFERENCES filesystems(id) ON DELETE CASCADE,
  -- A path entry (`<id>/<path>`): the path inside the filesystem
  -- the row covers, '' for the whole filesystem. Held by its text,
  -- so it need not exist: a node renamed or moved out of it leaves
  -- the row, one placed at it takes it.
  path            TEXT NOT NULL DEFAULT '',
  -- With a path: the `<id>/<path>/*` entry, everything below the
  -- folder at the path, current and future, archived nodes included,
  -- never the folder itself. A policy may hold both rows of a path.
  descendants     BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (policy_id, filesystem_id, path, descendants)
);

-- The primary key only serves policy-first lookups: the cascade on
-- a filesystem delete looks up by filesystem.
CREATE INDEX policy_filesystems_filesystem
  ON policy_filesystems (filesystem_id);

-- The environments a policy's environment scoped capabilities apply
-- to. A row covers the environment, and what it inherits from its
-- ancestors. A `descendants` row (the `<id>/*` entry) covers every
-- environment below it instead, at any depth, current and future,
-- archived ones included, but not the environment itself: a policy
-- may hold both rows of one environment. Referencing by id, a
-- renamed or moved environment keeps every policy granting it, and
-- a subtree its anchor.
CREATE TABLE policy_environments (
  policy_id       UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  environment_id  UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  descendants     BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (policy_id, environment_id, descendants)
);

-- Likewise, for the cascade on an environment delete.
CREATE INDEX policy_environments_environment
  ON policy_environments (environment_id);

-- The encryption keys a policy's key scoped capabilities apply to
-- (`encryption_key:wrap`: the WrapKey / UnwrapKey api, used only
-- while the key holds is_kms). It outlives the archive (a purge
-- drops it) like the other grants.
CREATE TABLE policy_encryption_keys (
  policy_id          UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  encryption_key_id  UUID NOT NULL REFERENCES encryption_keys(id) ON DELETE CASCADE,
  PRIMARY KEY (policy_id, encryption_key_id)
);

-- Likewise, for the cascade on an encryption key delete.
CREATE INDEX policy_encryption_keys_encryption_key
  ON policy_encryption_keys (encryption_key_id);

-- The providers a policy's provider scoped capabilities apply to.
CREATE TABLE policy_providers (
  policy_id    UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  provider_id  UUID NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
  PRIMARY KEY (policy_id, provider_id)
);

-- Likewise, for the cascade on a provider delete.
CREATE INDEX policy_providers_provider
  ON policy_providers (provider_id);

-- The roles a policy grants, in the order the write gave them
-- (`position`), which the policy reads back. Expanded into their
-- capabilities at evaluation time, so a role edit reaches every
-- policy granting it. A role a policy grants cannot be deleted.
CREATE TABLE policy_roles (
  policy_id  UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  role_id    UUID NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
  position   INT NOT NULL,
  PRIMARY KEY (policy_id, role_id)
);

-- The policies granting a role: its in-use check and its edit's
-- subset rule look up by role.
CREATE INDEX policy_roles_role ON policy_roles (role_id);

-- Secret mappings: the resolution config on top of a provider
-- (the remote config, mode + path + field) serving one
-- environment. An environment can hold several mappings. Names a
-- local secret does not resolve fall through them in position
-- order, first match wins. Mappings are configuration and delete
-- directly (no archive, like policies); purging their provider or
-- environment deletes them (cascade).
CREATE TABLE secret_mappings (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  -- The environment this mapping serves.
  environment_id  UUID NOT NULL
    REFERENCES environments(id) ON DELETE CASCADE,
  provider_id     UUID NOT NULL
    REFERENCES providers(id) ON DELETE CASCADE,
  -- The mapping's place in the environment's fallback chain:
  -- local secrets first, then mappings by ascending position
  -- (created_at breaks ties), first match wins.
  position        BIGINT NOT NULL DEFAULT 0
    CONSTRAINT secret_mappings_position_nonneg
    CHECK (position >= 0),
  -- How variable names map onto the remote store: one remote
  -- secret holding all names as a map, or a remote secret per
  -- name under 'path'.
  mode            TEXT NOT NULL DEFAULT 'Map'
    CHECK (mode IN ('Map', 'Path')),
  -- Vault: KV v2 location 'mount/sub/path'. Barbican: the map
  -- secret name (Map mode) or the per-name prefix (Path mode).
  path            TEXT NOT NULL DEFAULT '',
  -- Path mode, Vault only: the key within each fetched KV secret
  -- holding the value.
  field           TEXT,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL
);

-- Mapping names are scoped to their environment, like secrets.
-- Also serves environment-scoped lookups (leading column).
CREATE UNIQUE INDEX secret_mappings_environment_name
  ON secret_mappings(environment_id, name);
CREATE INDEX secret_mappings_provider
  ON secret_mappings(provider_id);
CREATE INDEX secret_mappings_name_trgm
  ON secret_mappings USING GIN (name gin_trgm_ops);

-- The Mogh supporter key (mogh_supporter), set by an admin over
-- the supporter api: it is no config setting. Only one row.
-- The key holds its instance private key: an app secret, in an
-- envelope under the app key like users' TOTP secrets, and moved
-- with them when the app key changes.
CREATE TABLE supporter_key (
  id               INTEGER PRIMARY KEY
    CONSTRAINT supporter_key_singleton CHECK (id = 1),
  encryption_key   UUID NOT NULL REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  data_key         TEXT NOT NULL,
  data_key_nonce   TEXT NOT NULL,
  data_data        TEXT NOT NULL,
  data_data_nonce  TEXT NOT NULL,
  created_at       TIMESTAMPTZ NOT NULL,
  updated_at       TIMESTAMPTZ NOT NULL
);

-- The branding of an organization's supporter key: its icon, the
-- icon's size, whether the icon stands alone, without the name, and
-- whether icon and name take the place of the CICADA home button.
-- Set by an admin over the supporter api, and read by every
-- user's browser. Only one row.
-- Nothing in it is secret, so it is kept as it is (an uploaded icon
-- is in it as a data url, up to about 350 KB). It outlives the key:
-- the UI shows it only for a key it verified.
CREATE TABLE supporter_branding (
  id          INTEGER PRIMARY KEY
    CONSTRAINT supporter_branding_singleton CHECK (id = 1),
  branding    JSONB NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

-- The audit trail: one row per api request that writes, or whose
-- read reveals protected content, recording who (actor), when,
-- and what (method + the resource addressed). Requests addressing
-- several resources (batch deletes) produce one row per resource,
-- so filtering by target surfaces every operation that touched a
-- resource.
--
-- Actor and target are snapshots, not foreign keys: audit rows
-- must outlive the resources they mention, so deleting a user or
-- filesystem never cascades here. Payloads are never stored —
-- secret values and file contents must not leak into the trail.
CREATE TABLE logs (
  id           UUID PRIMARY KEY,
  -- Deletes of archivable resources record 'Archive' when the
  -- request archived the resource (the first stage of the
  -- two-stage delete) and 'Delete' when it removed one
  -- permanently, decided at record time in audit.rs. 'Login'
  -- rows are the logins the auth server reports (auth/audit.rs).
  operation    TEXT NOT NULL CHECK (operation IN
    ('Read', 'Create', 'Update', 'Archive', 'Delete', 'Login')),
  -- The request method, eg. 'CreateSecret'.
  method       TEXT NOT NULL,
  -- 'System' is Core's own work outside any request (the startup
  -- sync of the workload users): the nil actor_id, the actor_name
  -- 'Core', the ip 0.0.0.0. It is no credential.
  actor_type   TEXT NOT NULL
    CHECK (actor_type IN
      ('User', 'Device', 'OnboardingKey', 'RecoveryKey', 'System')),
  actor_id     UUID NOT NULL,
  -- The username / device name at request time.
  actor_name   TEXT NOT NULL,
  -- The client ip the request came from: the socket peer, or the
  -- forwarded client address when the peer is a trusted proxy
  -- (the same ip the source ip whitelists check). Device websocket
  -- requests carry the ip the connection was opened from. 0.0.0.0
  -- for the 'System' actor.
  ip           INET NOT NULL,
  -- The resource the request addressed, if any: kind, plus id
  -- and/or name depending on how the request referenced it. An
  -- enum like every other (the LogTargetKind strings): audit rows
  -- outlive code versions (90 days by default, forever with the
  -- retention off), so a variant renamed or dropped takes the
  -- migration mapping the old rows with it, or the logs listing
  -- would fail on them.
  target_type  TEXT CHECK (target_type IN ('Filesystem', 'Node',
    'Secret', 'Environment', 'Provider', 'SecretMapping',
    'LoginProvider', 'TrustedIssuer', 'EncryptionKey', 'Checkpoint',
    'Policy', 'Role', 'User', 'Device', 'OnboardingKey',
    'RecoveryKey', 'ApiKey', 'ApiToken', 'SigningKey')),
  target_id    UUID,
  target_name  TEXT,
  -- Node targeted rows carry their owning filesystem, so the
  -- ListLogs target filter (target_id OR target_filesystem)
  -- surfaces all node activity under the filesystem. A Filesystem
  -- targeted row therefore always means the request addressed the
  -- filesystem itself.
  target_filesystem  UUID,
  -- The environments a record concerns: a secret target's
  -- environment; an interpolated file read's environments,
  -- expanded to the ancestors they inherit (root first) in the
  -- order the read applied them; an inheriting environment
  -- export's or Vault map read's ancestors (the environment
  -- itself is the target). The ids (an element is NULL when no
  -- active environment matched the reference at record time)
  -- and, in parallel, their paths then, or the reference as the
  -- request gave it where nothing matched (a snapshot, like
  -- target_name). NULL on a row concerning no environment (a
  -- plain file read, a write to anything but a secret). The
  -- ListLogs target filter matches the ids, so filtering by an
  -- environment surfaces its secrets' requests and the reads that
  -- revealed its secrets.
  target_environments       UUID[],
  target_environment_names  TEXT[],
  -- The error message when the request failed, NULL on success:
  -- what the ListLogs failed filter splits on.
  error        TEXT,
  -- When the credential a Login row issued expires: the session
  -- jwt's ttl, or a workload exchange's rule ttl capped at it.
  -- Stamped at grant time, so a later rule or config edit never
  -- moves it (and rule / issuer disable cuts access off earlier
  -- anyway). Only Login rows carry it.
  login_expires_at  TIMESTAMPTZ,
  CONSTRAINT logs_login_expires CHECK (
    login_expires_at IS NULL OR operation = 'Login'
  ),
  -- Windowed read dedupe: repeated successful reads of the same
  -- resource by the same client collapse into one row whose count
  -- increments (updated_at tracks the latest read) instead of one
  -- row per request. Rows are keyed by read_window: the record
  -- time (create_log's now(), after the request resolved) truncated
  -- to the dedupe window in Rust (db/query/log.rs), so a burst of
  -- reads produces at most one row per window.
  -- Writes and failed reads keep one row per request (read_window
  -- stays NULL): every failure is worth its own record.
  count        BIGINT NOT NULL DEFAULT 1,
  read_window  TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL,
  updated_at   TIMESTAMPTZ NOT NULL
);

-- The list orders by created_at DESC: a backward scan here (a DESC
-- single column index takes every insert on its leftmost leaf and
-- splits it 50/50). Also serves the retention prune and the
-- dashboard activity windows. The actor / target filters narrow the
-- list, so those indexes carry the sort too.
CREATE INDEX logs_created_at ON logs(created_at);
CREATE INDEX logs_actor ON logs(actor_id, created_at DESC);
CREATE INDEX logs_target ON logs(target_id, created_at DESC)
  WHERE target_id IS NOT NULL;
-- Serves the target_names filter: the login providers and trusted
-- issuers from the Core config have no row, so their logins are
-- recorded, and listed, by name.
CREATE INDEX logs_target_name ON logs(target_name, created_at DESC)
  WHERE target_name IS NOT NULL;
-- Serves a target_kinds-only filter (`target_type = ANY($kinds)`
-- with no narrower target / actor filter): a rare kind on a large
-- trail would otherwise walk logs_created_at past everything else.
CREATE INDEX logs_target_type ON logs(target_type, created_at DESC)
  WHERE target_type IS NOT NULL;
CREATE INDEX logs_target_filesystem
  ON logs(target_filesystem, created_at DESC)
  WHERE target_filesystem IS NOT NULL;
-- Serves the environment id branch of the target filter
-- (`target_environments && $ids`).
CREATE INDEX logs_target_environments
  ON logs USING GIN (target_environments)
  WHERE target_environments IS NOT NULL;
-- Serves the ips filter (`ip <<= ANY($ranges)`). GiST inet_ops,
-- not btree: a btree only turns `<<=` into an index range for a
-- single constant network, while GiST serves the array form with
-- a bitmap scan (one index search per range).
CREATE INDEX logs_ip ON logs USING GIST (ip inet_ops);
-- Serves the server-side Method sort (method, then created_at DESC
-- / id DESC within a method). Logs is the busiest table (kept for
-- audit_log_retention_days, forever at 0), so without this every
-- Method-sorted page is a full scan + top-N sort. Matches the
-- ascending sort exactly. The descending direction walks the index
-- backwards, which orders the methods right but reverses
-- created_at within each method, so the first page reads (and
-- sorts) that method's whole group. Cheap while one method does
-- not dominate the table, and the price of keeping a single index
-- here.
CREATE INDEX logs_method ON logs (method, created_at DESC);
-- The Logins tab (ListLogs locked to operation = 'Login'): logins can
-- be a sliver of the trail, which a created_at walk reads past in
-- full. Ascending, like logs_created_at.
CREATE INDEX logs_login ON logs(created_at) WHERE operation = 'Login';
-- The failed requests (ListLogs failed = true): what the dashboard
-- counts as errors, and a sliver of the trail an unfiltered
-- created_at walk would read past in full. Ascending, like
-- logs_created_at. The successful ones (failed = false) are the
-- bulk of the trail and walk logs_created_at.
CREATE INDEX logs_failed ON logs(created_at) WHERE error IS NOT NULL;
-- The writes of the trail, newest first (ListLogs with operations
-- among Create / Update / Archive / Delete): what the UI's topbar
-- notifications poll. On an instance its devices mostly read from,
-- the writes are a sliver of the trail, which a created_at walk
-- reads past in full. Ascending, like logs_created_at.
CREATE INDEX logs_writes ON logs(created_at)
  WHERE operation IN ('Create', 'Update', 'Archive', 'Delete');

-- What the terms filter matches: the request, who made it, what
-- it addressed, from where, and (on a failed one) the error
-- message, so a term narrows the failures to one kind of error.
-- host() is the bare address (no /32 suffix). The error is the
-- request's whole cause chain, uncapped (a provider's response
-- body can be in it), so only its first 1024 characters are
-- searchable: enough to hold the message a caller saw, and a
-- bound on what every failed row adds to the trigram index.
--
-- Computed, not stored. A stored column repeated these columns in
-- every row, about a fifth of its size, and every listing read it
-- back. The index below holds the trigrams. A filter computes the
-- text from the row by the same call (query::log), so the planner
-- matches it to the index. A standard SQL body, so its functions
-- are bound at creation, like log_environments_digest below.
CREATE FUNCTION log_search_text(
  method TEXT, actor_name TEXT, target_name TEXT, ip INET, error TEXT
) RETURNS TEXT
LANGUAGE sql IMMUTABLE PARALLEL SAFE
RETURN method || ' ' || actor_name || ' ' || coalesce(target_name, '')
  || ' ' || host(ip) || ' ' || left(coalesce(error, ''), 1024);

-- Serves the terms filter, see the trigram indexes note up top.
CREATE INDEX logs_search_trgm ON logs USING GIN (
  log_search_text(method, actor_name, target_name, ip, error)
    gin_trgm_ops
);

-- A fixed-size stand-in for target_environments in the read
-- dedupe key: the sha256 of the ids in order, joined by ',', with
-- 'null' for a NULL element (an unresolved reference: never a
-- uuid's text, so it stays distinct from any id, and from an absent
-- element). It is kept as its 32 raw bytes, half the size of its
-- hex text. An empty array digests '', a NULL array is NULL (so
-- NULLS NOT DISTINCT groups the rows concerning no environment).
-- The raw array cannot be the key: an interpolated read may name
-- any number of environments (expanded to their ancestors), and a
-- btree entry is capped at about 2.7 kB, past which the insert
-- fails (54000) and the read's audit row with it.
--
-- IMMUTABLE, as an index expression must be. array_to_string and
-- convert_to are only STABLE in general, because an element type's
-- output can depend on settings (a timestamp's on DateStyle /
-- TimeZone) and a conversion on the database encoding; a uuid's
-- text (uuid_out) is fixed ASCII, and sha256 is IMMUTABLE, so for
-- UUID[] the result depends on the argument alone. sha256 rather
-- than md5, which Postgres builds in FIPS mode refuse (every
-- deduped read's audit insert would fail). (Declared
-- IMMUTABLE over a STABLE body, the planner never inlines it, so
-- the index and create_log's ON CONFLICT arbiter both match the
-- call itself.) create_log names this exact expression. A
-- standard SQL body, so its functions are bound at creation and
-- no search_path at call time (index maintenance runs under a
-- restricted one) can change them.
CREATE FUNCTION log_environments_digest(ids UUID[]) RETURNS BYTEA
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
RETURN sha256(convert_to(array_to_string(ids, ',', 'null'), 'UTF8'));

-- The arbiter for create_log's INSERT .. ON CONFLICT upsert.
-- NULLS NOT DISTINCT makes NULL target columns compare equal
-- (target-less reads, id-only / name-only references), so those
-- rows dedupe too instead of always inserting. The interpolated
-- environments are part of the key, as their digest
-- (log_environments_digest above, which keeps the entry bounded
-- however many a read names). Reading the same file with a
-- different environment set reveals different secrets, so it gets
-- its own row (unresolved names digest as 'null' elements, so
-- they dedupe among themselves too). So is the client ip: the
-- same client reading from a second address gets a second row, so
-- a new source address never hides in another row's count. The
-- rest of the key is bounded too: create_log caps target_name at
-- 1 kB (db/query/log.rs, MAX_LOG_TARGET_NAME_BYTES), the method is
-- one of the api's request names.
CREATE UNIQUE INDEX logs_read_dedupe ON logs (
  actor_id, method, target_type, target_id, target_name,
  log_environments_digest(target_environments), ip, read_window
) NULLS NOT DISTINCT
WHERE read_window IS NOT NULL;

-- updated_at is enforced database-side on every UPDATE, so
-- application queries cannot forget to bump it (it is user-visible,
-- periphery surfaces node updated_at as file mtime). Node / secret
-- updated_at is also periphery's content cache key and a
-- GetEnvironmentsFingerprint input, so every content write must
-- move it, and a rewrap or a cipher conversion, which change no
-- content, must not (see envelope_bump_updated_at below).
--
-- A cipher conversion (a key's cipher changed, encryption::conversion)
-- re-encrypts unchanged contents under a fresh data key and nonce,
-- which no trigger can tell from a content write without decrypting.
-- Its writes say so instead: each sets `cicada.cipher_conversion`
-- for its own transaction (query::conversion), and the triggers
-- below keep the row's stamp when nothing but the envelope changed.

CREATE FUNCTION bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

-- The tables holding a credential envelope (login providers and
-- trusted issuers; the providers table folds the same rule into
-- providers_bump_updated_at below, which also skips its sync
-- stamp) bump updated_at on every UPDATE but a rewrap of the
-- credential, like the envelope tables (envelope_bump_updated_at
-- below): a key rotation moves its wrapped data key onto another
-- master key over the same ciphertext (its nonce unchanged) and
-- changes nothing else. That is no change of the provider, and a
-- bump would move what is computed from it (a secret provider's
-- updated_at goes into the fingerprint of every environment mapped
-- through it, so remote Cores and devices would re-render them all
-- for nothing). A cipher conversion of the credential is no change
-- either (see above). The rows are small: compared whole, as json.
CREATE FUNCTION credential_bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.credential_key IS DISTINCT FROM OLD.credential_key
     AND (NEW.credential_data_nonce
         IS NOT DISTINCT FROM OLD.credential_data_nonce
       OR current_setting('cicada.cipher_conversion', true) = 'on')
     AND to_jsonb(NEW) - ARRAY['updated_at', 'encryption_key',
       'credential_key', 'credential_key_nonce', 'credential_data',
       'credential_data_nonce']
     IS NOT DISTINCT FROM
     to_jsonb(OLD) - ARRAY['updated_at', 'encryption_key',
       'credential_key', 'credential_key_nonce', 'credential_data',
       'credential_data_nonce']
  THEN
    NEW.updated_at = OLD.updated_at;
    RETURN NEW;
  END IF;
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

CREATE TRIGGER encryption_keys_updated_at
  BEFORE UPDATE ON encryption_keys
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
-- users.workload_subject is telemetry (which workload used the
-- user last, rewritten by every token exchange of a rule matched
-- by many repositories / refs), not a change of the user: like
-- devices.last_seen_at below, writes touching only it must not
-- bump updated_at.
CREATE FUNCTION users_bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS
$$
BEGIN
  IF to_jsonb(NEW) - 'updated_at' - 'workload_subject'
     IS DISTINCT FROM
     to_jsonb(OLD) - 'updated_at' - 'workload_subject'
  THEN
    NEW.updated_at = now();
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER users_updated_at
  BEFORE UPDATE ON users
  FOR EACH ROW EXECUTE FUNCTION users_bump_updated_at();
CREATE TRIGGER external_logins_updated_at
  BEFORE UPDATE ON external_logins
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER login_providers_updated_at
  BEFORE UPDATE ON login_providers
  FOR EACH ROW EXECUTE FUNCTION credential_bump_updated_at();
CREATE TRIGGER trusted_issuers_updated_at
  BEFORE UPDATE ON trusted_issuers
  FOR EACH ROW EXECUTE FUNCTION credential_bump_updated_at();
CREATE TRIGGER api_keys_updated_at
  BEFORE UPDATE ON api_keys
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER api_tokens_updated_at
  BEFORE UPDATE ON api_tokens
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER signing_keys_updated_at
  BEFORE UPDATE ON signing_keys
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER roles_updated_at
  BEFORE UPDATE ON roles
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
-- Insert-only today (reports and the prunes), but the stamp
-- column is there and the rule is uniform: every table with
-- updated_at carries the trigger (schema_checks enforces it).
CREATE TRIGGER hook_runs_updated_at
  BEFORE UPDATE ON hook_runs
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
-- devices.last_seen_at is liveness telemetry, not a config change.
-- Writes touching only it must not bump updated_at (which the UI
-- reads as "when the device was last modified").
-- Compares the row minus the telemetry column, like the
-- filesystem / filesystem provider triggers below, so a future
-- config column bumps updated_at by default.
CREATE FUNCTION devices_bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS
$$
BEGIN
  IF to_jsonb(NEW) - 'updated_at' - 'last_seen_at'
     IS DISTINCT FROM
     to_jsonb(OLD) - 'updated_at' - 'last_seen_at'
  THEN
    NEW.updated_at = now();
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER devices_updated_at
  BEFORE UPDATE ON devices
  FOR EACH ROW EXECUTE FUNCTION devices_bump_updated_at();
CREATE TRIGGER onboarding_keys_updated_at
  BEFORE UPDATE ON onboarding_keys
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER recovery_keys_updated_at
  BEFORE UPDATE ON recovery_keys
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
-- Sync status stamps (filesystems.synced_commit / last_sync /
-- last_error, providers.last_sync) are telemetry, not
-- config. The provider poll writes them every cycle, and an
-- unconditional bump would make "last modified" lie for sourced
-- filesystems and their providers (cf. devices.last_seen_at).
--
-- Like the devices trigger, these compare the row MINUS the
-- status columns, so a future config column bumps updated_at by
-- default and only new status columns need adding to the
-- exclusion. A provider's credential rewrap or cipher conversion is
-- no change either (see credential_bump_updated_at).
CREATE FUNCTION providers_bump_updated_at()
RETURNS trigger
LANGUAGE plpgsql AS
$$
DECLARE
  unchanged TEXT[] := ARRAY['updated_at', 'last_sync'];
BEGIN
  IF NEW.credential_key IS DISTINCT FROM OLD.credential_key
     AND (NEW.credential_data_nonce
         IS NOT DISTINCT FROM OLD.credential_data_nonce
       OR current_setting('cicada.cipher_conversion', true) = 'on')
  THEN
    unchanged := unchanged || ARRAY['encryption_key',
      'credential_key', 'credential_key_nonce', 'credential_data',
      'credential_data_nonce'];
  END IF;
  IF to_jsonb(NEW) - unchanged IS DISTINCT FROM to_jsonb(OLD) - unchanged
  THEN
    NEW.updated_at = now();
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER providers_updated_at
  BEFORE UPDATE ON providers
  FOR EACH ROW EXECUTE FUNCTION providers_bump_updated_at();

CREATE FUNCTION filesystems_bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS
$$
BEGIN
  IF to_jsonb(NEW) - 'updated_at' - 'synced_commit'
       - 'last_sync' - 'last_error'
     IS DISTINCT FROM
     to_jsonb(OLD) - 'updated_at' - 'synced_commit'
       - 'last_sync' - 'last_error'
  THEN
    NEW.updated_at = now();
  END IF;
  RETURN NEW;
END
$$;

CREATE TRIGGER filesystems_updated_at
  BEFORE UPDATE ON filesystems
  FOR EACH ROW EXECUTE FUNCTION filesystems_bump_updated_at();
CREATE TRIGGER environments_updated_at
  BEFORE UPDATE ON environments
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
-- The envelope tables (nodes, secrets, checkpoints) bump updated_at
-- on every UPDATE but a rewrap: moving a row's envelope onto another
-- master key (the key rotations' rewrap_data_key_if, key-wide,
-- filesystem / environment wide, moved subtrees and the checkpoints
-- moving with their file or secret, and UpdateCheckpointEncryptionKey)
-- writes a new wrapped data key over the same ciphertext. The
-- contents are unchanged, so it is no modification: a bump would
-- have devices refetch every rotated file and secret, and move the
-- environments' fingerprints, for nothing. A rewrap is told apart
-- without reading the data: the wrapped data key changes while the
-- ciphertext's nonce does not (every encryption of contents, a
-- content write or an envelope key rotation re-encrypting them,
-- draws a fresh data key and nonce), and no other column changes.
-- A cipher conversion, whose fresh nonce looks like a content write,
-- is told apart by its transaction's `cicada.cipher_conversion` (see
-- above), and kept the same way when nothing but the envelope
-- changed.
-- The rows are compared as copies with the envelope's key half, the
-- ciphertext (and its nonce) and updated_at cleared: a comparison
-- including the ciphertext would detoast it (a whole file, per
-- rewrapped row).
-- A node's synced marker cleared (or set) alone is no modification
-- either: the source release clears every marker of the filesystem
-- (filesystem_source.rs), and a bump would have devices refetch the
-- whole tree, though no contents changed.
-- Every other UPDATE bumps, one changing nothing included.
CREATE FUNCTION envelope_bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS
$$
DECLARE
  new_row RECORD;
  old_row RECORD;
BEGIN
  -- Nested: an expression naming synced_oid only plans on nodes.
  IF TG_TABLE_NAME = 'nodes' THEN
    IF NEW.synced_oid IS DISTINCT FROM OLD.synced_oid
       AND NEW.data_key IS NOT DISTINCT FROM OLD.data_key
       AND NEW.data_data_nonce IS NOT DISTINCT FROM OLD.data_data_nonce
    THEN
      new_row := NEW;
      old_row := OLD;
      new_row.updated_at := NULL;
      old_row.updated_at := NULL;
      new_row.synced_oid := NULL;
      old_row.synced_oid := NULL;
      new_row.data_data := NULL;
      old_row.data_data := NULL;
      IF new_row IS NOT DISTINCT FROM old_row THEN
        NEW.updated_at = OLD.updated_at;
        RETURN NEW;
      END IF;
    END IF;
  END IF;
  IF NEW.data_key IS DISTINCT FROM OLD.data_key
     AND (NEW.data_data_nonce IS NOT DISTINCT FROM OLD.data_data_nonce
       OR current_setting('cicada.cipher_conversion', true) = 'on')
  THEN
    new_row := NEW;
    old_row := OLD;
    new_row.updated_at := NULL;
    old_row.updated_at := NULL;
    new_row.encryption_key := NULL;
    old_row.encryption_key := NULL;
    new_row.data_key := NULL;
    old_row.data_key := NULL;
    new_row.data_key_nonce := NULL;
    old_row.data_key_nonce := NULL;
    new_row.data_data := NULL;
    old_row.data_data := NULL;
    new_row.data_data_nonce := NULL;
    old_row.data_data_nonce := NULL;
    IF new_row IS NOT DISTINCT FROM old_row THEN
      NEW.updated_at = OLD.updated_at;
      RETURN NEW;
    END IF;
  END IF;
  NEW.updated_at = now();
  RETURN NEW;
END
$$;

CREATE TRIGGER nodes_updated_at
  BEFORE UPDATE ON nodes
  FOR EACH ROW EXECUTE FUNCTION envelope_bump_updated_at();
CREATE TRIGGER secrets_updated_at
  BEFORE UPDATE ON secrets
  FOR EACH ROW EXECUTE FUNCTION envelope_bump_updated_at();
CREATE TRIGGER checkpoints_updated_at
  BEFORE UPDATE ON checkpoints
  FOR EACH ROW EXECUTE FUNCTION envelope_bump_updated_at();
CREATE TRIGGER policies_updated_at
  BEFORE UPDATE ON policies
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER secret_mappings_updated_at
  BEFORE UPDATE ON secret_mappings
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER supporter_key_updated_at
  BEFORE UPDATE ON supporter_key
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER supporter_branding_updated_at
  BEFORE UPDATE ON supporter_branding
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
CREATE TRIGGER logs_updated_at
  BEFORE UPDATE ON logs
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();

-- Nothing takes a new reference to an archived encryption key. A
-- key is archived only while no active item references it (the
-- in-use check of batch_delete_encryption_keys_checked, run with
-- the key row locked FOR UPDATE), and is not loaded until it is
-- restored: whatever was newly stored under it would read as
-- uninitialized. A write checks its key before its transaction (the
-- data is encrypted first; a provider sync encrypts a whole chunk
-- from its listing), and its foreign key does not close the gap:
-- the FOR KEY SHARE lock of the reference check waits out an
-- archive holding the key row, then passes on the archived row,
-- which still exists. This check takes the same lock and reads the
-- row the lock was granted on (under READ COMMITTED a lock that
-- waited returns the row as the archive left it): a write either
-- locks the key first, and is then an active reference the
-- archive's in-use check waits for and sees, or follows the archive
-- and is refused (409 through conflict_on_unique_violation, on
-- 'encryption_key_active').
--
-- It guards every column naming the key data or a credential rests
-- under (nodes, secrets, checkpoints, the filesystem / environment
-- default keys, the providers' credentials, the app secrets, the
-- shares of Split keys), on
-- an insert and on a row moving onto another key. A write keeping
-- its row's key takes no new reference (the archive needed that
-- row archived or moved off first), and a restore moves no key: it
-- checks its keys itself (ensure_keys_active).
CREATE FUNCTION refuse_archived_encryption_key() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  new_key UUID;
  old_key UUID;
  key_name TEXT;
  key_archived BOOLEAN;
BEGIN
  IF TG_TABLE_NAME = 'users' THEN
    new_key := NEW.totp_encryption_key;
    IF TG_OP = 'UPDATE' THEN
      old_key := OLD.totp_encryption_key;
    END IF;
  ELSE
    new_key := NEW.encryption_key;
    IF TG_OP = 'UPDATE' THEN
      old_key := OLD.encryption_key;
    END IF;
  END IF;
  IF new_key IS NULL OR new_key IS NOT DISTINCT FROM old_key THEN
    RETURN NEW;
  END IF;
  -- No `archived` filter in the WHERE: a row filtered out on the
  -- statement's snapshot is never locked, so the wait (and the
  -- re-read after it) would not happen.
  SELECT name, archived IS NOT NULL INTO key_name, key_archived
    FROM encryption_keys WHERE id = new_key FOR KEY SHARE;
  IF key_archived THEN
    RAISE EXCEPTION 'Encryption key ''%'' is archived: nothing can '
      'be stored under it until it is restored (if it was archived '
      'while this write was under way, retry)', key_name
      USING ERRCODE = 'check_violation',
        CONSTRAINT = 'encryption_key_active';
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER providers_active_encryption_key
  BEFORE INSERT OR UPDATE OF encryption_key ON providers
  FOR EACH ROW WHEN (NEW.encryption_key IS NOT NULL)
  EXECUTE FUNCTION refuse_archived_encryption_key();
CREATE TRIGGER users_active_encryption_key
  BEFORE INSERT OR UPDATE OF totp_encryption_key ON users
  FOR EACH ROW WHEN (NEW.totp_encryption_key IS NOT NULL)
  EXECUTE FUNCTION refuse_archived_encryption_key();
CREATE TRIGGER login_providers_active_encryption_key
  BEFORE INSERT OR UPDATE OF encryption_key ON login_providers
  FOR EACH ROW WHEN (NEW.encryption_key IS NOT NULL)
  EXECUTE FUNCTION refuse_archived_encryption_key();
CREATE TRIGGER trusted_issuers_active_encryption_key
  BEFORE INSERT OR UPDATE OF encryption_key ON trusted_issuers
  FOR EACH ROW WHEN (NEW.encryption_key IS NOT NULL)
  EXECUTE FUNCTION refuse_archived_encryption_key();
CREATE TRIGGER filesystems_active_encryption_key
  BEFORE INSERT OR UPDATE OF encryption_key ON filesystems
  FOR EACH ROW WHEN (NEW.encryption_key IS NOT NULL)
  EXECUTE FUNCTION refuse_archived_encryption_key();
CREATE TRIGGER nodes_active_encryption_key
  BEFORE INSERT OR UPDATE OF encryption_key ON nodes
  FOR EACH ROW WHEN (NEW.encryption_key IS NOT NULL)
  EXECUTE FUNCTION refuse_archived_encryption_key();
CREATE TRIGGER environments_active_encryption_key
  BEFORE INSERT OR UPDATE OF encryption_key ON environments
  FOR EACH ROW WHEN (NEW.encryption_key IS NOT NULL)
  EXECUTE FUNCTION refuse_archived_encryption_key();
CREATE TRIGGER secrets_active_encryption_key
  BEFORE INSERT OR UPDATE OF encryption_key ON secrets
  FOR EACH ROW WHEN (NEW.encryption_key IS NOT NULL)
  EXECUTE FUNCTION refuse_archived_encryption_key();
CREATE TRIGGER checkpoints_active_encryption_key
  BEFORE INSERT OR UPDATE OF encryption_key ON checkpoints
  FOR EACH ROW WHEN (NEW.encryption_key IS NOT NULL)
  EXECUTE FUNCTION refuse_archived_encryption_key();
CREATE TRIGGER supporter_key_active_encryption_key
  BEFORE INSERT OR UPDATE OF encryption_key ON supporter_key
  FOR EACH ROW WHEN (NEW.encryption_key IS NOT NULL)
  EXECUTE FUNCTION refuse_archived_encryption_key();
CREATE TRIGGER encryption_key_parts_active_encryption_key
  BEFORE INSERT OR UPDATE OF encryption_key ON encryption_key_parts
  FOR EACH ROW EXECUTE FUNCTION refuse_archived_encryption_key();
