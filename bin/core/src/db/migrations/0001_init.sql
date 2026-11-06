-- The schema of Cicada's database.
--
-- Resource ids are UUIDv7, so they sort by creation time. The API
-- shows them in TypeID form (`fs_01m0grvwgbn2n1ewgh7scsdrec`), see
-- cicada_client::entities::typeid.
--
-- This migration requires PostgreSQL 15, for NULLS NOT DISTINCT on
-- logs_read_dedupe. pg_trgm is a trusted extension bundled with
-- Postgres. Installing it requires CREATE on the database, which
-- its owner has.
--
-- Recurring shapes:
--
-- * Archive-before-delete (`archived`). A first delete stamps the
--   column, which hides the row from normal queries. A second
--   delete removes the row permanently. Names are unique among
--   active rows only (partial unique indexes), so an archived row
--   never blocks creating or restoring one with its name.
-- * Encrypted envelopes. A wrapped data key and the ciphertext rest
--   in four columns (`*_key`, `*_key_nonce`, `*_data`,
--   `*_data_nonce`), beside the encryption key they rest under.
--   Where the envelope is optional, a CHECK holds it to all columns
--   or none.
-- * Encryption key indexes (`*_encryption_key`). They serve the
--   RESTRICT check of a key purge, the key's in-use check, and the
--   rotation listings.
-- * Trigram indexes (`*_trgm`). They serve the name searches, which
--   btree indexes cannot. Those are the `terms` filter of the List*
--   requests and the substring and similarity matching of Search.
--   The filter is one `name ILIKE $n` clause per term, since an
--   `ILIKE ALL(array)` is not indexable. A table has no trigram
--   index where another index narrows its listing first.
-- * Source ip whitelists (`cidr_whitelist`). They hold CIDR ranges
--   and bare ips. An empty one allows every ip.
-- * Config columns (`config`). A json object holding the settings
--   of a row that need no index, constraint or reference of their
--   own. Cicada types it (db::config), so a setting added later is
--   just a field on that type and doesn't require a migration. The
--   database only holds it to be an object. A write merges the
--   fields it names into the stored object. No null is stored, and
--   an absent field reads as its default. The tables likely to grow
--   settings have the column, empty until one does.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- The schema's compatibility level, which Cicada reads at startup
-- to decide whether it may run on this database. Migrations only
-- run forward, so after an upgrade the database is ahead of the
-- version it came from. Most migrations leave that version working
-- and keep the level. A migration that an older version must not
-- run past raises it. Cicada refuses to start on a level above its
-- own (db::SCHEMA_COMPAT). The README beside this file has the
-- rules.
CREATE TABLE schema_compat (
  id     INTEGER PRIMARY KEY
    CONSTRAINT schema_compat_singleton CHECK (id = 1),
  level  INTEGER NOT NULL
);

INSERT INTO schema_compat (id, level) VALUES (1, 1);

-- Encryption keys: the master keys that data envelopes are wrapped
-- under. The kind says where the key material lives:
--
-- * Memory: entered on each startup, never stored.
-- * Disk: in a key file on the Cicada host, at `path`.
-- * Database: in the row itself, in `key`.
-- * External: in a KMS reached through a provider (below), whose
--   kind decides the store. The row only holds the key's location
--   on the provider, in `key`: the OvhKms-wrapped blob, the
--   Barbican secret ref, or the Vault KV path.
-- * Split: in shares, one per part. A part is another key, and each
--   share is envelope encrypted under its part
--   (encryption_key_parts below).
CREATE TABLE encryption_keys (
  id                      UUID PRIMARY KEY,
  name                    TEXT NOT NULL,
  kind                    TEXT NOT NULL CHECK (kind IN
    ('Memory', 'Disk', 'Database', 'External', 'Split')),
  -- The AEAD cipher the key encrypts with. Each ciphertext records
  -- its own cipher in a format marker, so data written under
  -- another cipher still decrypts. A change re-encrypts everything
  -- under the key with the new cipher, row by row
  -- (encryption::conversion).
  cipher                  TEXT NOT NULL DEFAULT 'XChaCha20Poly1305'
    CHECK (cipher IN ('XChaCha20Poly1305', 'Aes256Gcm')),
  -- Whether a re-encryption under `cipher` is unfinished.
  --
  -- * An update changing the cipher sets it. So does an update
  --   sending the same cipher again while it is set, which runs the
  --   re-encryption again. Sending it while the flag is clear does
  --   nothing.
  -- * The run that leaves nothing under the key on another cipher
  --   clears it.
  -- * While it is set, the key's entity counts what is left
  --   (`unconverted_items`). The count scans everything under the
  --   key, which reads of the key are spared otherwise.
  -- * Data moved onto the key later keeps its own cipher, since a
  --   rotation only rewraps the data key. That does not set the
  --   flag. The next re-encryption converts it.
  cipher_pending          BOOLEAN NOT NULL DEFAULT FALSE,
  key                     TEXT,
  -- A random value (base64url) and its encryption under the key,
  -- without associated data. Every load checks the key material
  -- against them. A change of the cipher encrypts the value again
  -- with the new one, after checking both against the loaded key
  -- (encryption::conversion).
  verification            TEXT NOT NULL,
  verification_encrypted  TEXT NOT NULL,
  verification_nonce      TEXT NOT NULL,
  -- Disk: the path of the base64 encoded key file on the Cicada
  -- host.
  path                    TEXT,
  -- External: the provider holding the connection and the
  -- credential. Exactly the External kind has one. The foreign key
  -- is added below `providers`, which references this table for its
  -- bootstrap key.
  provider                UUID,
  CONSTRAINT encryption_keys_provider_by_kind CHECK (
    (kind = 'External') = (provider IS NOT NULL)
  ),
  -- External keys on an OvhKms provider: the id (UUID) of the
  -- remote service key wrapping the master key. It is per key, so
  -- the keys on one provider can be wrapped by different service
  -- keys. External keys on a Cicada provider: the remote encryption
  -- key (id or name) whose WrapKey wrapped the master key.
  key_id                  TEXT,
  -- A Split key's material is the shares of its parts
  -- (encryption_key_parts). It has no key, file, or location of its
  -- own.
  CONSTRAINT encryption_keys_split_fields CHECK (
    kind <> 'Split' OR (key IS NULL AND path IS NULL AND key_id IS NULL)
  ),
  -- The key used for newly encrypted data when none is picked
  -- explicitly. At most one key holds the flag (partial unique
  -- index below). When none does, the most recently created active
  -- key is the default. Archiving clears it.
  is_default              BOOLEAN NOT NULL DEFAULT FALSE,
  -- The app key: the key the app secrets rest under. Those are the
  -- users' TOTP secrets, the client secrets of stored login
  -- providers, the reviewer credentials of trusted issuers, and the
  -- supporter key.
  --
  -- * A key of any kind may hold the flag. A Memory key is the
  --   operator's call. After a restart, and until it is
  --   initialized, TOTP only passes with a recovery code and stored
  --   login providers are disabled.
  -- * Choosing a key moves every app secret onto it.
  -- * At most one key holds the flag (partial unique index below).
  --   When none does, new app secrets rest under the default key if
  --   it loads by itself (encryption_key_self_loading below), else
  --   under the newest active key that does.
  -- * Archiving clears it.
  is_app                  BOOLEAN NOT NULL DEFAULT FALSE,
  -- Whether the key serves the WrapKey / UnwrapKey api. Other
  -- Cicadas (their Cicada providers) wrap their master keys under
  -- it, and this Cicada acts as their KMS. Calling the api requires
  -- `encryption_key:wrap` on the key, and each call is audited.
  -- Setting or removing the flag requires `encryption_key:custody`.
  -- Any number of keys may hold it. It survives the archive: wrap
  -- and unwrap refuse an archived key and resume on its restore.
  is_kms                  BOOLEAN NOT NULL DEFAULT FALSE,
  -- A key can only be archived while no active item references it.
  -- An archived key is not loaded until it is restored. Archived
  -- items keep referencing it: the RESTRICT foreign keys hold its
  -- purge until they are purged, and they cannot be restored before
  -- it.
  archived                TIMESTAMPTZ,
  -- Archiving clears both flags in the same statement. This CHECK
  -- keeps a flag write that raced the archive off the archived row.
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

-- Providers: the connections to external systems that encryption
-- keys, secret mappings, and filesystems are served through. A
-- provider is an endpoint and one credential. The kind decides the
-- system and what it serves:
--
-- * OvhKms, an OVHcloud KMS domain: encryption keys.
-- * Barbican, an OpenStack Key Manager: encryption keys and
--   secrets.
-- * Vault, a Vault or OpenBao: encryption keys and secrets.
-- * Cicada, another Cicada: encryption keys (through its WrapKey /
--   UnwrapKey api, see encryption_keys.is_kms), secrets, and
--   filesystems.
-- * Git, a git host: filesystems.
--
-- One credential serves any number of keys, mappings, and
-- filesystems on the provider. So a credential rotation, or a
-- rotation creating a new key against the same KMS, touches one
-- row. The write api refuses linking a resource the kind does not
-- serve.
--
-- The credential comes from one of three sources:
--
-- * Files on the Cicada host, referenced by path (`token_path`,
--   `certificate_path`).
-- * The credential envelope, encrypted under a bootstrap key of any
--   kind. With a Memory or Disk bootstrap key, a breach of the host
--   disk yields no credential and no master key material. With a
--   Database one, a breach of the database is enough.
-- * A workload identity (`jwt_path`). No credential is stored then.
--
-- An External bootstrap key chains the provider behind another one
-- (key -> provider -> bootstrap key -> ...), loaded lazily. The
-- chain must end at a key that is not External, so a loop is
-- refused (ensure_acyclic_key_chain below).
CREATE TABLE providers (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  kind            TEXT NOT NULL CHECK (kind IN
    ('OvhKms', 'Barbican', 'Vault', 'Cicada', 'Git')),
  -- Git: the base https URL that repository paths are appended to,
  -- or a local path prefix. Cicada: the remote Cicada's base URL.
  -- The others: the service's REST endpoint.
  endpoint        TEXT NOT NULL,
  -- The connection settings beyond the endpoint, each of which only
  -- some kinds accept: the login endpoint, the OVH KMS domain id,
  -- the public id of the credential, the Vault namespace, mounts,
  -- and JWT role, Keystone's federated login, and the secret cache
  -- ttl. This is a config column, typed by
  -- db::config::ProviderConfig. That type documents every field and
  -- holds the rule of which kinds accept it.
  --
  -- What follows stays in columns. CHECKs tie the credential
  -- sources to each other and to the envelope, and the poller's
  -- query filters on the poll interval.
  config          JSONB NOT NULL DEFAULT '{}'
    CONSTRAINT providers_config_object
    CHECK (jsonb_typeof(config) = 'object'),
  -- The workload identity token file on the Cicada host: a JWT the
  -- platform issues and rotates, such as a projected Kubernetes
  -- service account token or a SPIFFE JWT-SVID. A Vault provider
  -- logs in with it at its auth mount, as a role. A Cicada provider
  -- exchanges it at the remote Cicada's /auth/token. A Barbican
  -- provider presents it to Keystone's federated login. It excludes
  -- every other credential source (providers_jwt_exclusive below).
  jwt_path             TEXT,
  CONSTRAINT providers_jwt_kind CHECK (
    jwt_path IS NULL OR kind IN ('Vault', 'Cicada', 'Barbican')
  ),
  -- Credential files on the Cicada host. The token file holds the
  -- bearer token, the AppRole secret id, the application credential
  -- secret, the Cicada api secret or signing key, or the git https
  -- token. For OvhKms, the certificate file holds the mTLS access
  -- certificate PEM, with its private key appended or in the key
  -- file.
  token_path            TEXT,
  certificate_path      TEXT,
  certificate_key_path  TEXT,
  -- Only OvhKms presents a certificate. The write api refuses the
  -- files on other kinds, and this CHECK holds hand writes to the
  -- same rule.
  CONSTRAINT providers_certificate_kind CHECK (
    (certificate_path IS NULL AND certificate_key_path IS NULL)
    OR kind = 'OvhKms'
  ),
  -- The bootstrap key and the credential envelope encrypted under
  -- it. The plaintext is a JSON object holding the parts the kind
  -- uses: `token`, `certificate`, or both. The certificate is the
  -- OvhKms mTLS certificate PEM with its private key appended.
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
  -- A provider with a workload identity holds no credential. The
  -- write api enforces it, and this CHECK holds hand writes to it.
  CONSTRAINT providers_jwt_exclusive CHECK (
    jwt_path IS NULL OR (
      credential_data IS NULL AND token_path IS NULL
      AND certificate_path IS NULL AND certificate_key_path IS NULL
    )
  ),
  -- Every kind holds a credential or a workload identity, except a
  -- git host: public repositories need none.
  CONSTRAINT providers_credential_required CHECK (
    kind = 'Git'
    OR credential_data IS NOT NULL
    OR token_path IS NOT NULL
    OR certificate_path IS NOT NULL
    OR jwt_path IS NOT NULL
  ),
  -- For the filesystems synced from the provider: the seconds
  -- between automatic syncs, and when the last one ran, which
  -- schedules the next. An interval of 0 leaves the manual Refresh
  -- only. The cap of 100 years keeps the poller's interval
  -- arithmetic in range. The outcome of each repository's sync
  -- lands on its filesystem.
  poll_interval_secs  BIGINT NOT NULL DEFAULT 300
    CONSTRAINT providers_poll_interval_range
    CHECK (poll_interval_secs BETWEEN 0 AND 3153600000),
  last_sync       TIMESTAMPTZ,
  -- A provider can only be archived while no active encryption key
  -- lives on it, since the key could no longer load. Archived keys
  -- keep referencing it: the RESTRICT foreign key holds its purge,
  -- and they cannot be restored before it. Archiving suspends the
  -- resolution of its mappings and the syncs of its filesystems,
  -- and keeps both configured. The purge deletes the mappings and
  -- releases the filesystems' sources.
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

-- The shares of Split keys, one row per part. A row holds the
-- part's share of the Split key's master key, envelope encrypted
-- under the part. The master key is the XOR of every share. The row
-- id is the share's associated data, behind a domain prefix
-- (encryption::split).
--
-- The part column is `encryption_key`, the key the envelope rests
-- under, as on every other envelope holder. A rotation moves a
-- share onto another key, which then is the part. A cipher
-- conversion re-encrypts it, and refuse_archived_encryption_key
-- guards it. A re-split replaces every row of the key in one
-- transaction, so a load reading them in one statement sees one
-- generation.
CREATE TABLE encryption_key_parts (
  id                UUID PRIMARY KEY,
  -- The Split key the share belongs to. Its purge deletes its
  -- shares.
  split_key         UUID NOT NULL REFERENCES encryption_keys(id)
    ON DELETE CASCADE,
  -- The order the parts are listed in.
  position          SMALLINT NOT NULL,
  -- The part: the key the share rests under. It cannot be purged
  -- while any Split key holds a share under it, archived ones
  -- included. It cannot be archived while an active one does
  -- (ENCRYPTION_KEY_IN_USE).
  encryption_key    UUID NOT NULL REFERENCES encryption_keys(id)
    ON DELETE RESTRICT,
  share_key         TEXT NOT NULL,
  share_key_nonce   TEXT NOT NULL,
  share_data        TEXT NOT NULL,
  share_data_nonce  TEXT NOT NULL,
  CONSTRAINT encryption_key_parts_position
    UNIQUE (split_key, position),
  -- Two shares under one key would give that key both of them. The
  -- split would then hold one part fewer than it shows.
  CONSTRAINT encryption_key_parts_distinct
    UNIQUE (split_key, encryption_key),
  CONSTRAINT encryption_key_parts_not_self
    CHECK (encryption_key <> split_key)
);

CREATE INDEX encryption_key_parts_part
  ON encryption_key_parts (encryption_key);

-- Which key loads through which, whatever the state of the keys. A
-- key loads through its provider's bootstrap key, and a Split key
-- through each of its parts. Every walk of the load chains follows
-- these edges: forward in encryption_key_chain below, and backward
-- for the keys loading through a key
-- (query::encryption_key_part::dependent_keys).
CREATE VIEW encryption_key_edges AS
  SELECT k.id AS from_key, p.encryption_key AS to_key
  FROM encryption_keys k
  JOIN providers p ON p.id = k.provider
  WHERE p.encryption_key IS NOT NULL
  UNION ALL
  SELECT kp.split_key, kp.encryption_key
  FROM encryption_key_parts kp;

-- The load chain from a key, whatever the state of the keys: every
-- key its load goes through. That is the key and its provider, then
-- the provider's bootstrap key and that key's provider, and so on.
-- For a Split key it continues through each of its parts. The
-- result is a tree, so a key reached by two paths is listed twice.
-- Callers ask EXISTS or read one row. A key repeated on a path ends
-- the path as its `is_cycle` row.
--
-- This is the one walk behind the loop trigger
-- (ensure_acyclic_key_chain below), encryption_key_self_loading,
-- the login secret guards, and the pre-checks of the write handlers
-- (key_chain_reaches_provider, key_chain_reaches_key).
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

-- Whether the key loads by itself, without an operator. No key on
-- its load chain is a Memory key, which is entered after every
-- restart, or archived, which is never loaded. The chain includes
-- the key itself and, for a Split key, its parts and theirs. It
-- must not loop. The fallback for new app secrets, used when no app
-- key is chosen, only picks such a key.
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
-- nonce. A nonce is 24 bytes for XChaCha20-Poly1305 and 12 for
-- AES-256-GCM, stored base64url as 32 and 16 characters. The result
-- is NULL without a nonce, and for a length no known cipher uses.
--
-- The format marker of the ciphertext names the cipher too. It
-- heads the ciphertext, which for a file is stored out of line
-- (TOAST), so reading it would fetch a chunk of every row. The
-- nonce is a short column of the row itself. A new cipher sharing a
-- nonce length with another one would need the marker instead. The
-- listings and counts of the cipher re-encryption read this
-- function (query::conversion).
CREATE FUNCTION nonce_cipher(nonce TEXT)
RETURNS TEXT
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
  SELECT CASE length(nonce)
    WHEN 32 THEN 'XChaCha20Poly1305'
    WHEN 16 THEN 'Aes256Gcm'
  END
$$;

-- Refuses a write that would make a key load through itself. An
-- External key loads through its provider's credential, which loads
-- through the provider's bootstrap key, which may itself be
-- External (key -> provider -> bootstrap key -> ...). A Split key
-- loads through each of its parts. Every path must end at a key
-- loading on its own. A loop would wait on its own load forever.
--
-- On the key and provider tables only an update can close a loop,
-- since nothing points at a new row yet. A share row can close one
-- on an insert too: a re-split inserts the shares of an existing
-- key. Any loop a write closes passes through the written row. So
-- the walk starts there (a key from itself, a provider from its new
-- bootstrap key, a share from its Split key), and any repeat is the
-- new loop. Archived rows are walked too, so a restore never brings
-- a loop back.
--
-- The advisory lock ('KeyChain' in ASCII) serializes the check
-- against every other edge change until commit. Cicada runs at READ
-- COMMITTED, where each statement of this volatile function reads a
-- fresh snapshot, taken after the lock. So two crossing changes,
-- each closing half of a loop, cannot both pass: the second sees
-- the first's commit.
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

-- Whether every group of a principal or a policy falls within
-- `managed`, the managed groups of an identity capability. A group
-- falls within them when an entry names it, or when it is below a
-- prefix entry. The entry '<prefix>/*' covers the groups named
-- '<prefix>/...' at any depth, and never '<prefix>' itself.
--
-- A row without groups falls within none. Only the capability on
-- every group reaches it, and that case binds NULL instead of
-- calling this function. The filters of the listings use it.
-- permission::within is the same rule for one principal.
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
  -- The password hash. Empty when password login is not set up.
  password           TEXT NOT NULL DEFAULT '',
  passkey            JSONB,
  -- The TOTP secret, an app secret (encryption_keys.is_app). Its
  -- envelope rests under the app key, with the user id as
  -- associated data, and follows the flag. All NULL when TOTP is
  -- not set up.
  totp_encryption_key UUID
    REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  totp_key           TEXT,
  totp_key_nonce     TEXT,
  totp_data          TEXT,
  totp_data_nonce    TEXT,
  -- The bcrypt hashes of the unused TOTP recovery codes. An
  -- enrollment sets them and shows the codes once. A recovery login
  -- removes one. Unenrollment empties them.
  totp_recovery_codes TEXT[] NOT NULL DEFAULT '{}',
  -- Whether an external login skips the second factor the user
  -- enrolled and leaves it to the provider. External logins are the
  -- OIDC, GitHub, and Google logins, token exchange, and the jwt
  -- login of the Vault api. A user who turns it off completes the
  -- second factor after a provider login. Token exchange then
  -- refuses them, since it cannot ask for a second factor.
  external_skip_2fa  BOOLEAN NOT NULL DEFAULT TRUE,
  groups             TEXT[] NOT NULL DEFAULT '{}',
  -- Root: every capability on everything, and the powers no
  -- capability grants. Those are acting on other admins, managing
  -- login providers and trusted issuers, setting paths on the
  -- Cicada host, choosing the app key, and setting the supporter
  -- key.
  admin              BOOLEAN NOT NULL DEFAULT FALSE,
  -- Checked on every login and api call of the user.
  cidr_whitelist     TEXT[] NOT NULL DEFAULT '{}',
  -- Set on the user of a workload identity rule (trusted_issuers
  -- below): the auth ids of the trusted issuer and of its rule.
  -- Such a user only acts through the short lived tokens its
  -- workloads get by token exchange. Every exchange applies the
  -- groups of the rule. The user never holds a login credential of
  -- its own, which would outlive the rule. It is never an admin:
  -- the policies naming its groups grant its access.
  workload_issuer    TEXT,
  workload_rule      TEXT,
  -- The subject (`sub`) of the latest token exchanged for the user.
  -- It tells which repository, run, or service account used the
  -- user last.
  workload_subject   TEXT NOT NULL DEFAULT '',
  -- Ended login sessions. A session jwt issued before
  -- `sessions_valid_after` is refused (401, uncounted), except the
  -- one whose SHA-256 (hex) is `sessions_kept`. A change of how the
  -- user logs in sets both and keeps the session making the change:
  -- a new password, a 2FA change, or an unlinked login.
  -- EndUserSessions sets them and keeps no session. NULL when no
  -- session was ended.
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
-- External ids are unique per provider only. So the link is keyed
-- by (provider_id, external_id), and the same id issued by another
-- provider never finds this user.
CREATE TABLE external_logins (
  id           UUID PRIMARY KEY,
  user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  -- The auth id of the login provider. For a stored provider it is
  -- login_providers.provider_id. For one from Cicada's config file
  -- it is the reserved id 'oidc', 'github', or 'google', which is
  -- why there is no foreign key. Deleting a stored provider deletes
  -- its links in the same transaction.
  provider_id  TEXT NOT NULL,
  -- The provider's kind when the link was made (display only).
  kind         TEXT NOT NULL CHECK (kind IN ('Oidc', 'Github', 'Google')),
  external_id  TEXT NOT NULL,
  -- The groups this link put into users.groups (OIDC group
  -- mapping). A reported group the user already held otherwise is
  -- not recorded here, so it is never removed. The recorded groups
  -- are removed again by the next login once the provider stops
  -- reporting them, by an unlink, or by the provider's deletion.
  -- Groups granted inside Cicada or through another link stay.
  groups       TEXT[] NOT NULL DEFAULT '{}',
  created_at   TIMESTAMPTZ NOT NULL,
  updated_at   TIMESTAMPTZ NOT NULL,
  UNIQUE (user_id, provider_id),
  UNIQUE (provider_id, external_id)
);

-- External login providers (OIDC, GitHub, Google) that admins
-- manage over the auth api. The ones from Cicada's config file are
-- never stored here. The auth server owns the shape of the
-- configuration, so `config` holds it as it arrives: the kind
-- tagged ExternalLoginProviderConfig json. The client secret is the
-- exception. It is blanked out of the json and stored in the
-- credential envelope as an app secret (encryption_keys.is_app). It
-- rests under the app key and follows the flag, so no provider has
-- a key of its own choice. A provider without a client secret, a
-- public OIDC client, holds no envelope and no key.
CREATE TABLE login_providers (
  id                     UUID PRIMARY KEY,
  -- The id the auth server generated for the provider, stored on
  -- the users' links (external_logins.provider_id). It is never
  -- reused and, unlike the slug, never changes.
  provider_id            TEXT NOT NULL UNIQUE,
  name                   TEXT NOT NULL,
  -- The part of the provider's login and callback urls that names
  -- it (/auth/external/{slug}/callback). It is made of lowercase
  -- letters, digits, and single hyphens, and defaults to the name.
  -- It is unique among the providers, and the auth server also
  -- checks it against the ones from Cicada's config file. The
  -- users' links carry provider_id, never the slug, so the slug can
  -- change. A change also changes the redirect URI to register.
  slug                   TEXT NOT NULL,
  registration_disabled  BOOLEAN NOT NULL DEFAULT FALSE,
  config                 JSONB NOT NULL
    CHECK (config->>'kind' IN ('Oidc', 'Github', 'Google')),
  -- The auth server's TokenExchangeConfig json: whether tokens the
  -- provider issues can be exchanged for a Cicada token (RFC 8693).
  -- The default '{}' disables it.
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

-- Token issuers trusted for workload identity, which admins manage
-- over the auth api. A machine exchanges the token its platform
-- issues it, such as a CI job's OIDC token or a Kubernetes service
-- account token, for a short lived Cicada token. The issuer's rules
-- decide which tokens are accepted, and each rule acts as its own
-- user (users.workload_issuer, users.workload_rule).
--
-- The auth server owns the shape, so `config` holds the whole
-- TrustedIssuer as it arrives. The reviewer credential of a
-- TokenReview issuer is the exception: the bearer token Cicada
-- presents to the cluster's TokenReview API. Like a login
-- provider's client secret, it is blanked out of the json and
-- stored in the credential envelope as an app secret. Everything
-- else about an issuer is public: the issuer url, audiences, claim
-- patterns, and verification keys. An issuer without a reviewer
-- credential holds no envelope and no key. That is every other keys
-- source, and TokenReview through a device.
CREATE TABLE trusted_issuers (
  id                     UUID PRIMARY KEY,
  -- The id the auth server generated for the issuer, stored on the
  -- users of its rules. It is never reused.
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
  -- The bcrypt hash of the key's secret. The secret itself is never
  -- stored.
  secret      TEXT NOT NULL,
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  expires_at  TIMESTAMPTZ,
  -- Checked on requests using the key, on top of the user's
  -- whitelist.
  cidr_whitelist TEXT[] NOT NULL DEFAULT '{}',
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL,
  UNIQUE (user_id, name)
);

-- No trigram index on name. The one name search is the `terms`
-- filter of a user's key listing, which the (user_id, name) unique
-- index narrows by user first. Search does not cover api keys. So
-- the planner would never choose one. The same holds for
-- signing_keys.

-- Short lived tokens minted from api keys, by CreateApiToken and by
-- the AppRole login of the Vault compatible api. A token acts as
-- its key's user (api_keys.user_id). It carries that user's
-- permissions until `expires_at` and is renewable up to
-- `max_expires_at`. Deleting the row revokes it, as do the cascades
-- from its key and its user. Only the sha256 hash of the token
-- string is stored.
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

-- Key pairs that users authenticate requests with (mogh_auth
-- signing keys). The user keeps the private key and signs each
-- request. The Ed25519 signature (X-API-SIGNATURE) covers the host,
-- method, path and query, timestamp, nonce, and body of the
-- request. Cicada stores the public key only and verifies the
-- signature with it, so it holds nothing that could sign for the
-- user. The rules of api_keys apply: names unique per user, the
-- enabled flag, the expiry, and a source ip whitelist on top of the
-- user's.
CREATE TABLE signing_keys (
  id          UUID PRIMARY KEY,
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  -- Base64 spki der, in the canonical form the request handshake
  -- produces. It is unique here and, through
  -- credential_public_keys, across every credential kind.
  public_key  TEXT NOT NULL UNIQUE,
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  expires_at  TIMESTAMPTZ,
  -- Checked on requests signed with the key, on top of the user's
  -- whitelist.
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
  -- When the device was last seen. With a websocket that is its
  -- last inbound frame, flushed periodically while connected and at
  -- connect and disconnect. Without one it is its latest signed
  -- http request, throttled. This is telemetry, not config (see the
  -- devices_updated_at trigger).
  last_seen_at TIMESTAMPTZ,
  -- Checked on every request of the device.
  cidr_whitelist TEXT[] NOT NULL DEFAULT '{}',
  -- How long each of the device's public keys authenticates after
  -- its created_at, in seconds. With 0 a key never expires. The
  -- write layer keeps nonzero values at an hour or more.
  key_max_age_secs BIGINT NOT NULL DEFAULT 0
    CONSTRAINT devices_key_max_age_nonneg CHECK (key_max_age_secs >= 0),
  -- When key_max_age_secs last changed. The expiry of a key counts
  -- from the later of its created_at and this time. So a change
  -- never expires a key at once, and it gives an expired key a
  -- fresh lifetime.
  key_max_age_set_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- Ephemeral devices. Cicada deletes the device once it has not
  -- been seen for this many seconds, with no websocket and no
  -- signed request. The window counts from the later of two times:
  -- the device's last sign of life (last_seen_at, or created_at
  -- before any) and Cicada's own start. A disabled device is not
  -- deleted. With 0 the device is never deleted. The write layer
  -- keeps nonzero values at ten minutes or more, past the longest
  -- reconnect gap of a healthy device.
  delete_after_disconnect_secs BIGINT NOT NULL DEFAULT 0
    CONSTRAINT devices_delete_after_disconnect_nonneg
      CHECK (delete_after_disconnect_secs >= 0),
  -- A config column, with no setting yet.
  config      JSONB NOT NULL DEFAULT '{}'
    CONSTRAINT devices_config_object
    CHECK (jsonb_typeof(config) = 'object'),
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX devices_name_trgm
  ON devices USING GIN (name gin_trgm_ops);

-- The public keys a device authenticates with. A request signed by
-- any of them is the device. A key belongs to exactly one device
-- (the primary key), which the auth lookup and the websocket
-- registry of one connection per device rely on.
--
-- A device holds more than one key only for a while. A Periphery
-- rotating its key pair adds the new public key in a request signed
-- with the old one, switches, then retires the old key in a request
-- signed with the new one. An admin can also stage a replacement.
-- The write layer keeps at least one key per device. A device row
-- is read together with its keys, aggregated as a `public_keys`
-- json column (db/query/device.rs).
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
  -- An onboarding key is one of two kinds (the CHECK below).
  --
  -- A key pair: the device signs its onboarding request with the
  -- private key, and Cicada finds the key by this public key.
  public_key  TEXT UNIQUE,
  -- Or a key bound to a trusted issuer rule: the device presents a
  -- token its platform issued it, such as a Kubernetes service
  -- account token, instead of a signature. Cicada verifies the
  -- token through the trusted issuer that `issuer_id` names
  -- (trusted_issuers.issuer_id) and matches it against the issuer's
  -- rule `rule_id`. The token onboards with the key bound to that
  -- rule. A rule has at most one key (the UNIQUE below), so a
  -- matched rule names exactly one.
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
  -- Checked on every request presenting the key.
  cidr_whitelist TEXT[] NOT NULL DEFAULT '{}',
  -- The key_max_age_secs of the devices it onboards.
  device_key_max_age_secs BIGINT NOT NULL DEFAULT 0
    CONSTRAINT onboarding_keys_device_key_max_age_nonneg
      CHECK (device_key_max_age_secs >= 0),
  -- The delete_after_disconnect_secs of the devices it onboards.
  device_delete_after_disconnect_secs BIGINT NOT NULL DEFAULT 0
    CONSTRAINT onboarding_keys_device_delete_after_disconnect_nonneg
      CHECK (device_delete_after_disconnect_secs >= 0),
  -- A config column, with no setting yet.
  config      JSONB NOT NULL DEFAULT '{}'
    CONSTRAINT onboarding_keys_config_object
    CHECK (jsonb_typeof(config) = 'object'),
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX onboarding_keys_name_trgm
  ON onboarding_keys USING GIN (name gin_trgm_ops);

-- Single-use credentials that restore one device's access when its
-- own key no longer authenticates. A RecoverDevice request signed
-- with one replaces the device's public keys with the new key it
-- carries and sets consumed_at, in one transaction. Only the public
-- key is stored. A recovery key is deleted with its device.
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
-- alone. Its X-API-TYPE header picks the table and is not covered
-- by the signature. So one key must never belong to two
-- credentials, or a captured request could be replayed as the other
-- one within the timestamp tolerance.
--
-- The triggers below keep the table, and its primary key refuses a
-- second holder (409 in db/sql.rs). Row triggers do not fire on
-- TRUNCATE, so truncate this table with the others.
CREATE TABLE credential_public_keys (
  public_key  TEXT PRIMARY KEY,
  kind        TEXT NOT NULL CONSTRAINT credential_public_keys_kind
    CHECK (kind IN
      ('Device', 'OnboardingKey', 'RecoveryKey', 'SigningKey'))
);

-- Registers NEW.public_key for the credential kind TG_ARGV[0] and
-- releases OLD.public_key. It is an AFTER row trigger. So a
-- conflict within the table itself, a key held by another of its
-- rows, fails on that table's constraint first.
CREATE FUNCTION register_credential_public_key() RETURNS trigger
LANGUAGE plpgsql AS
$$
BEGIN
  -- An onboarding key bound to a trusted issuer rule holds no
  -- public key, so there is nothing to register or release.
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

-- The hook run log: one row per attempt to run a change hook that a
-- device reported (ReportHookRun). The device page lists them
-- (ListHookRuns, which requires device:read). The text fields come
-- from the device as its Periphery redacts them for its own log
-- lines, so the hook label and the action never carry credentials.
-- They are cut to server-side bounds at record time
-- (db/query/hook_run.rs).
--
-- Rows are immutable and deleted with their device. Each insert
-- cuts the device's log to its device_log_retention_cap newest
-- rows. The audit retention task enforces that cap too, and drops
-- the rows older than device_log_retention_days.
CREATE TABLE hook_runs (
  id            UUID PRIMARY KEY,
  device_id     UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  -- The hook as the device's config spells it
  -- (`mounts|action=target|...`), with credentials redacted.
  hook          TEXT NOT NULL,
  -- What the action did, in one line, eg. 'container restart app'.
  action        TEXT NOT NULL,
  -- What reported the change. Sync: a sync pass that wrote
  -- different bytes. Event: a change event Cicada pushed for a FUSE
  -- mount, which writes nothing.
  trigger       TEXT NOT NULL
    CHECK (trigger IN ('Sync', 'Event')),
  -- The changed mounts the hook ran for: their names, their
  -- mountpoints in parallel, and the environments of those mounts,
  -- deduplicated.
  mounts        TEXT[] NOT NULL,
  mountpoints   TEXT[] NOT NULL,
  environments  TEXT[] NOT NULL,
  -- Which attempt at this change the run was, counting from 1. A
  -- failed run is retried with backoff up to max_attempts, the
  -- hook's retries plus the first run.
  attempt       INTEGER NOT NULL,
  max_attempts  INTEGER NOT NULL,
  duration_ms   BIGINT NOT NULL,
  -- What the run failed with, NULL on success. The failed filter of
  -- ListHookRuns splits on it.
  error         TEXT,
  -- What the action reported while it ran: the output of an exec,
  -- the status and body start of an http response, or the
  -- containers acted on. NULL when it reported nothing.
  output        TEXT,
  created_at    TIMESTAMPTZ NOT NULL,
  updated_at    TIMESTAMPTZ NOT NULL
);

-- Serves the device page's listing (a device's runs, newest first)
-- and the per-device cap prune.
CREATE INDEX hook_runs_device
  ON hook_runs (device_id, created_at DESC);
-- Serves the age prune, which walks oldest first, like
-- logs_created_at.
CREATE INDEX hook_runs_created_at ON hook_runs (created_at);

-- Filesystems. One sourced from a provider (a git host or another
-- Cicada) is populated by materialized sync. Its source columns
-- name its own repository, with a ref and a subfolder, or its
-- remote filesystem. So one credential serves any number of them.
-- Cicada reconciles the source tree into ordinary node rows,
-- encrypted at rest and open to interpolation, so devices and every
-- other subsystem see plain nodes. The source is the source of
-- truth. Node writes on a sourced filesystem are refused, deletions
-- at the source archive nodes, and no checkpoints are written,
-- since the source already is the history.
CREATE TABLE filesystems (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  -- The filesystem-wide encryption key: every file on the
  -- filesystem encrypts under it. It resolves to the default key at
  -- creation. It is NULL only when no encryption key existed then,
  -- and the first file write sets the default of that moment.
  -- Changing it rotates every node onto the new key. Nodes whose
  -- own key still differs are an unfinished rotation, which the
  -- derived unrotated_nodes count shows.
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  checkpointing   TEXT NOT NULL DEFAULT 'Enabled'
    CHECK (checkpointing IN ('Enabled', 'Disabled')),
  interpolation   TEXT NOT NULL DEFAULT 'Brackets'
    CHECK (interpolation IN ('Brackets', 'CurlyBrackets', 'EnvVar', 'Disabled')),
  -- The source. A filesystem with a provider is sourced. Provider
  -- and repo are set together (filesystems_source_pair below). The
  -- sync status columns are read-only over the API.
  provider        UUID REFERENCES providers(id) ON DELETE RESTRICT,
  -- Git: the repository path on the provider, appended to its
  -- endpoint to form the clone URL, eg. 'org/configs' on
  -- 'https://github.com'. Cicada: the remote filesystem, by id
  -- (fs_..) or name.
  repo            TEXT,
  -- Git: the branch or tag synced from, NULL for the remote HEAD.
  -- Always NULL for Cicada sources.
  git_ref         TEXT,
  -- The source subfolder this filesystem materializes, or a single
  -- file, which becomes the only file at the filesystem root. Empty
  -- for the source root.
  subpath         TEXT NOT NULL DEFAULT '',
  -- Cicada sources only: the remote environments the remote Cicada
  -- renders the files with, as ids or paths, in order, later ones
  -- winning. When it is empty, files sync raw, as stored templates,
  -- and interpolate locally. The provider's kind lives on
  -- `providers`, where a CHECK cannot read it, so the write api
  -- holds the column to Cicada sources. This CHECK keeps it off
  -- local filesystems and ref-pinned sources, and makes every
  -- statement clearing a source reset it.
  source_environments TEXT[] NOT NULL DEFAULT '{}',
  CONSTRAINT filesystems_source_environments CHECK (
    cardinality(source_environments) = 0
    OR (provider IS NOT NULL AND git_ref IS NULL)
  ),
  -- The last successful sync, for change detection. Git: the
  -- commit. Cicada: an opaque sync stamp made of the tree digest,
  -- the remote filesystem id, and for rendered sources the
  -- fingerprint of the remote environments.
  synced_commit   TEXT,
  last_sync       TIMESTAMPTZ,
  last_error      TEXT,
  CONSTRAINT filesystems_source_pair CHECK (
    (provider IS NULL AND repo IS NULL)
    OR (provider IS NOT NULL AND repo IS NOT NULL AND repo <> '')
  ),
  archived        TIMESTAMPTZ,
  -- A config column, with no setting yet.
  config          JSONB NOT NULL DEFAULT '{}'
    CONSTRAINT filesystems_config_object
    CHECK (jsonb_typeof(config) = 'object'),
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX filesystems_name_active
  ON filesystems(name) WHERE archived IS NULL;

CREATE INDEX filesystems_name_trgm
  ON filesystems USING GIN (name gin_trgm_ops);

CREATE INDEX filesystems_encryption_key
  ON filesystems(encryption_key)
  WHERE encryption_key IS NOT NULL;

-- Serves the provider's listing of its sourced filesystems, the
-- sync engine's enumeration of sources, and the release of sources
-- on a purge.
CREATE INDEX filesystems_provider ON filesystems(provider)
  WHERE provider IS NOT NULL;

CREATE TABLE nodes (
  id              UUID PRIMARY KEY,
  filesystem      UUID NOT NULL REFERENCES filesystems(id) ON DELETE CASCADE,
  inode           BIGINT NOT NULL,
  -- The inode number of the parent, not a node id. The root inode 1
  -- has no row, and allocation starts at 2.
  parent          BIGINT NOT NULL DEFAULT 1,
  name            TEXT NOT NULL,
  -- The unix mode a device applies: the permission bits with
  -- setuid, setgid, and sticky, at most 0o7777 (4095), as the write
  -- api accepts it. A value out of range is refused here, rather
  -- than wrapped or masked when read.
  perm            INTEGER
    CONSTRAINT nodes_perm_range CHECK (perm BETWEEN 0 AND 4095),
  kind            TEXT NOT NULL DEFAULT 'Folder'
    CHECK (kind IN ('Folder', 'File')),
  checkpointing   TEXT NOT NULL DEFAULT 'Inherit'
    CHECK (checkpointing IN ('Inherit', 'Enabled', 'Disabled')),
  interpolation   TEXT NOT NULL DEFAULT 'Inherit'
    CHECK (interpolation IN ('Inherit', 'Brackets', 'CurlyBrackets', 'EnvVar', 'Disabled')),
  -- The key the node's data is wrapped under. That is the
  -- filesystem's key, except in the middle of a key rotation. The
  -- column exists per node so an unfinished rotation can be
  -- completed: each node left behind still names the key that
  -- decrypts it. The API cannot set it directly.
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  data_key         TEXT,
  data_key_nonce   TEXT,
  data_data        TEXT,
  data_data_nonce  TEXT,
  -- The source version marker of a synced node's data, written by
  -- the sync. A diff compares markers instead of decrypting file
  -- contents. Git blob ids and rendered Cicada markers are content
  -- addressed: equal markers mean equal content. Other Cicada
  -- markers name one version of a remote node, by node id and
  -- update stamp. A match then means no remote write moved the
  -- stamp in between. NULL on nodes that are not synced.
  synced_oid      TEXT,
  -- The plaintext byte length of the data, 0 for folders and for
  -- files without data. Every data write maintains it, so listings
  -- and attribute reads size files without decrypting. A key
  -- rotation rewraps the envelope without changing the plaintext,
  -- and leaves it alone.
  size            BIGINT NOT NULL DEFAULT 0,
  -- Archiving a folder stamps its whole subtree.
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
  -- key is only named together with one. Only files hold data.
  CONSTRAINT nodes_data_keyed CHECK (
    (encryption_key IS NULL) = (data_key IS NULL)
  ),
  CONSTRAINT nodes_data_on_files CHECK (data_key IS NULL OR kind = 'File')
);

CREATE INDEX nodes_fs_parent ON nodes(filesystem, parent);

-- Sibling names are unique among active nodes only. Inodes stay
-- unique across archived nodes too, so a restore never allocates
-- new ones.
CREATE UNIQUE INDEX nodes_fs_parent_name_active
  ON nodes(filesystem, parent, name) WHERE archived IS NULL;

CREATE INDEX nodes_name_trgm
  ON nodes USING GIN (name gin_trgm_ops);

CREATE INDEX nodes_encryption_key
  ON nodes(encryption_key)
  WHERE encryption_key IS NOT NULL;

-- Serves the `unrotated_nodes` count of each filesystem (the nodes
-- holding data under a key other than the filesystem's) and the
-- filesystem-wide rotation listing. Both are index-only, instead of
-- a heap fetch per node for every listed filesystem. The count
-- reads the two ranges below and above the filesystem's key, which
-- hold just the unrotated nodes (db/query/filesystem.rs).
--
-- The predicate names the key rather than the envelope, which
-- selects the same rows by nodes_data_keyed. data_data changes on
-- every content write. A predicate on it would make each of those
-- writes a non-HOT update touching every index on the table.
CREATE INDEX nodes_fs_key
  ON nodes(filesystem, encryption_key)
  WHERE encryption_key IS NOT NULL;

-- Serves the node archive listing, which orders by archive time,
-- newest first, as a backward scan. The index is ascending so every
-- archive lands on the rightmost leaf, which splits by fillfactor
-- instead of 50/50, like logs_created_at.
CREATE INDEX nodes_archived
  ON nodes(archived)
  WHERE archived IS NOT NULL;

-- Serves the dashboard's file count (GetCounts.files): the active
-- files per filesystem, across the instance or across the
-- filesystems granted to the caller. `nodes` is the largest table
-- on a busy instance. Without this index every home page load would
-- walk the whole tree of each filesystem, only to discard the
-- folders and the archived subtrees.
CREATE INDEX nodes_active_files
  ON nodes (filesystem)
  WHERE archived IS NULL AND kind = 'File';

-- Inode allocation: a counter row per filesystem. One UPSERT per
-- create allocates atomically, without a MAX(inode) race, and never
-- reuses the inode of a purged node.
CREATE TABLE inode_counters (
  filesystem  UUID PRIMARY KEY
    REFERENCES filesystems(id) ON DELETE CASCADE,
  -- The most recently allocated inode.
  last_inode  BIGINT NOT NULL
);

-- Environments: the containers secrets live in, as filesystems are
-- for nodes. An environment holds the environment-wide encryption
-- key and, through the secret mappings below, the external sources
-- its unresolved names fall back to. A read layers the requested
-- environments into one secret map, later ones winning. Within one
-- environment, local secrets resolve first, then its mappings in
-- position order, where the first match wins.
--
-- Environments form a tree. A child inherits its ancestors: a read
-- of `app/prod` layers `app` first, then `app/prod`. A child is
-- addressed everywhere by its path. Grants flow up, never down. A
-- policy granting `app/prod` reads what it inherits. A policy
-- granting `app` does not reach `app/prod`.
CREATE TABLE environments (
  id              UUID PRIMARY KEY,
  -- The leaf name, unique among active siblings through `path`. The
  -- api validates it (names.rs) as a single path component: not
  -- empty, not `.` or `..`, without `/` or NUL, and without the
  -- separators of the environment list and spec grammars.
  name            TEXT NOT NULL,
  -- The parent environment, NULL for a root. A parent is purged
  -- only once its children are gone: RESTRICT holds it, and the api
  -- refuses the delete first. An active environment has only active
  -- ancestors. Archiving refuses active children, and restoring
  -- refuses an archived parent.
  parent          UUID REFERENCES environments(id) ON DELETE RESTRICT,
  -- The names from the root down, joined by `/` (`app/prod`). The
  -- path of a root is its name. It is materialized: a rename,
  -- reparent, or restore rewrites it for the whole subtree in the
  -- same transaction, archived rows included, so a restore is
  -- consistent. Interpolation requests, mounts, the Vault
  -- compatible api, and the Terraform provider address environments
  -- by path.
  path            TEXT NOT NULL,
  description     TEXT NOT NULL DEFAULT '',
  -- The environment-wide encryption key: every secret in the
  -- environment encrypts under it. It behaves as
  -- filesystems.encryption_key does for files. The derived count of
  -- an unfinished rotation is unrotated_secrets.
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  -- An archived environment stops resolving: interpolation and the
  -- Vault api skip it. Its secrets stay in place for a restore.
  archived        TIMESTAMPTZ,
  -- A config column, with no setting yet.
  config          JSONB NOT NULL DEFAULT '{}'
    CONSTRAINT environments_config_object
    CHECK (jsonb_typeof(config) = 'object'),
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  CONSTRAINT environments_not_own_parent
    CHECK (parent IS NULL OR parent <> id)
);

-- Paths are unique among active environments only. That scopes
-- names to their siblings, since a path carries the parent's.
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
  -- The environment the secret belongs to. The same name can exist
  -- in several environments.
  environment     UUID NOT NULL
    REFERENCES environments(id) ON DELETE CASCADE,
  description     TEXT NOT NULL DEFAULT '',
  -- The key the secret's data is wrapped under: the environment's
  -- key, except in the middle of a key rotation (see
  -- nodes.encryption_key).
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  data_key         TEXT,
  data_key_nonce   TEXT,
  data_data        TEXT,
  data_data_nonce  TEXT,
  archived        TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  CONSTRAINT secrets_data_envelope CHECK (
    (data_key IS NULL) = (data_data IS NULL)
    AND (data_key IS NULL) = (data_key_nonce IS NULL)
    AND (data_key IS NULL) = (data_data_nonce IS NULL)
  ),
  -- As nodes_data_keyed.
  CONSTRAINT secrets_data_keyed CHECK (
    (encryption_key IS NULL) = (data_key IS NULL)
  )
);

-- Serves the listings of an environment, the cascade from it, and
-- the lookups by name that cover archived secrets too: versioned
-- Vault reads, metadata reads, undelete, and destroy. The partial
-- unique index below cannot serve those.
CREATE INDEX secrets_environment_name ON secrets(environment, name);

CREATE UNIQUE INDEX secrets_name_environment_active
  ON secrets(name, environment) WHERE archived IS NULL;

CREATE INDEX secrets_name_trgm
  ON secrets USING GIN (name gin_trgm_ops);

CREATE INDEX secrets_encryption_key
  ON secrets(encryption_key)
  WHERE encryption_key IS NOT NULL;

-- Serves the `unrotated_secrets` count of each environment and the
-- environment-wide rotation listing, like nodes_fs_key.
CREATE INDEX secrets_env_key
  ON secrets(environment, encryption_key)
  WHERE encryption_key IS NOT NULL;

-- Serves the secret archive listing, like nodes_archived.
CREATE INDEX secrets_archived
  ON secrets(archived)
  WHERE archived IS NOT NULL;

CREATE TABLE checkpoints (
  id              UUID PRIMARY KEY,
  -- The target: exactly one of node_id and secret_id is set.
  node_id         UUID REFERENCES nodes(id) ON DELETE CASCADE,
  secret_id       UUID REFERENCES secrets(id) ON DELETE CASCADE,
  name            TEXT NOT NULL DEFAULT '',
  description     TEXT NOT NULL DEFAULT '',
  -- The version number within the target's chain, which only counts
  -- up. The assign_checkpoint_version trigger below allocates it. A
  -- secret's chain is its complete value history, since every
  -- create and every value update writes a checkpoint. So the
  -- numbering gives each secret KV v2 style versions, which the
  -- Vault compatible api serves (`/vault/v1`). A node's chain holds
  -- only the writes that its checkpointing mode, or the
  -- `checkpoint` override of a request, kept. Sourced filesystems
  -- write none.
  version         INTEGER NOT NULL,
  -- The checkpoint's own data envelope, with its id as associated
  -- data, and the key it is wrapped under. Both are cleared on the
  -- tombstone of a destroyed version.
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  data_key         TEXT,
  data_key_nonce   TEXT,
  data_data        TEXT,
  data_data_nonce  TEXT,
  -- Set when the Vault compatible api destroys the version
  -- (`destroy/`). The row stays as a tombstone. The version keeps
  -- its number and shows as destroyed in the secret's KV metadata,
  -- as on Vault. Its data is removed permanently, and with it the
  -- hold on its encryption key. Tombstones serve the Vault version
  -- reads and metadata only. The native checkpoint reads, listings,
  -- updates, and deletes leave them out. Purging the target removes
  -- them with the rest of its chain. The newest checkpoint of a
  -- target is never a tombstone: destroy refuses the current
  -- version.
  destroyed_at    TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  CONSTRAINT checkpoints_one_target
    CHECK ((node_id IS NULL) <> (secret_id IS NULL)),
  -- A live checkpoint holds its whole envelope and its key. A
  -- tombstone holds neither.
  CONSTRAINT checkpoints_destroyed_no_data CHECK (
    CASE WHEN destroyed_at IS NULL
      THEN num_nulls(encryption_key, data_key, data_key_nonce,
        data_data, data_data_nonce) = 0
      ELSE num_nonnulls(encryption_key, data_key, data_key_nonce,
        data_data, data_data_nonce) = 0
    END
  )
);

-- The target indexes: the checkpoint chain of each secret and each
-- node, by version. Every read of one target's chain walks them.
--
-- Versions are unique within a chain, and stable. Deleting a
-- checkpoint must never renumber the ones after it, since Vault
-- clients cache version numbers. So the trigger below only counts
-- up from the current MAX, tombstones included. The native deletes
-- and Vault destroy refuse the newest checkpoint of a target, so
-- the MAX never rewinds. Only purging the target drops it.
--
-- The trigger numbers a chain in the order its checkpoints are
-- written, so the version order is the creation order.
-- list_checkpoints sorts its default (newest first) by version and
-- needs no created_at index. The indexes are partial because a row
-- has one target. The other index would hold a NULL entry for it,
-- on the table that grows with every data write.
CREATE UNIQUE INDEX checkpoints_secret_version
  ON checkpoints(secret_id, version) WHERE secret_id IS NOT NULL;
CREATE UNIQUE INDEX checkpoints_node_version
  ON checkpoints(node_id, version) WHERE node_id IS NOT NULL;

-- No trigram index on name. ListCheckpoints lists the checkpoints
-- of one target, which the target index narrows before the terms
-- filter. Nothing searches checkpoint names across targets.

CREATE INDEX checkpoints_encryption_key
  ON checkpoints(encryption_key);

-- Allocates the next version on insert, unless the insert set one.
-- It locks the target's row first. That serializes the checkpoint
-- inserts of a target, so MAX(version) + 1 cannot race a concurrent
-- insert.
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

-- Roles: named sets of capabilities that policies grant on their
-- scopes. The built-in roles are rows too (`builtin`). A policy
-- grants one by its name, which no custom role may use. Cicada
-- writes the definition of each built-in role at startup while
-- `auto_update` holds. Editing one clears the flag until a reset. A
-- custom role is granted by its id. It holds capabilities only,
-- never other roles.
CREATE TABLE roles (
  id            UUID PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE,
  description   TEXT NOT NULL DEFAULT '',
  -- By `area:verb` name, in catalog order. Those of a built-in role
  -- are flattened from the roles it includes.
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
  -- The groups the policy applies to. '{*}' applies it to every
  -- user and device.
  groups            TEXT[] NOT NULL DEFAULT '{}',
  -- The capabilities granted beside those of the roles, by
  -- `area:verb` name. Each applies to the scope of its kind below.
  capabilities      TEXT[] NOT NULL DEFAULT '{}',
  -- Every filesystem, current and future, instead of the ones
  -- listed in policy_filesystems below, which is empty then. The
  -- api writes it as `filesystems = ["*"]`.
  all_filesystems   BOOLEAN NOT NULL DEFAULT FALSE,
  -- Likewise for environments, over policy_environments.
  all_environments  BOOLEAN NOT NULL DEFAULT FALSE,
  -- Likewise for encryption keys, over policy_encryption_keys.
  all_encryption_keys BOOLEAN NOT NULL DEFAULT FALSE,
  -- Likewise for providers, over policy_providers.
  all_providers     BOOLEAN NOT NULL DEFAULT FALSE,
  -- The groups within which the device, onboarding key, and user
  -- capabilities apply. They reach a principal whose groups all
  -- fall within them (within_groups above). '{*}' stands for every
  -- group.
  managed_groups    TEXT[] NOT NULL DEFAULT '{}',
  created_at        TIMESTAMPTZ NOT NULL,
  updated_at        TIMESTAMPTZ NOT NULL
);

CREATE INDEX policies_name_trgm
  ON policies USING GIN (name gin_trgm_ops);
-- Serves the group overlap (`groups && $1`) in the filters of the
-- policy listings. The per-request grants query cannot use it: its
-- rule for everyone, a CASE around the overlap, rules the index
-- out. The planner prefers a sequential scan on a table this small
-- anyway.
CREATE INDEX policies_groups
  ON policies USING GIN (groups);

CREATE TABLE policy_filesystems (
  policy_id       UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  filesystem_id   UUID NOT NULL REFERENCES filesystems(id) ON DELETE CASCADE,
  -- A path entry (`<id>/<path>`): the path inside the filesystem
  -- that the row covers, empty for the whole filesystem. The row
  -- holds the path as text, so no node need exist there. A node
  -- renamed or moved away leaves the grant behind, and a node
  -- placed at the path comes under it.
  path            TEXT NOT NULL DEFAULT '',
  -- With a path: the `<id>/<path>/*` entry. It covers everything
  -- below the folder at the path, current and future, archived
  -- nodes included, and never the folder itself. A policy may hold
  -- both rows of a path.
  descendants     BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (policy_id, filesystem_id, path, descendants)
);

-- Serves the cascade from a filesystem delete, which looks up by
-- filesystem. The primary key only serves lookups by policy.
CREATE INDEX policy_filesystems_filesystem
  ON policy_filesystems (filesystem_id);

-- The environments that a policy's environment scoped capabilities
-- apply to. A row covers the environment and what it inherits from
-- its ancestors. A `descendants` row (the `<id>/*` entry) covers
-- every environment below it instead: at any depth, current and
-- future, archived ones included, and not the environment itself. A
-- policy may hold both rows of one environment. The rows reference
-- by id, so a renamed or moved environment keeps every policy
-- granting it, and a subtree keeps its anchor.
CREATE TABLE policy_environments (
  policy_id       UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  environment_id  UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  descendants     BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (policy_id, environment_id, descendants)
);

-- Likewise, for the cascade from an environment delete.
CREATE INDEX policy_environments_environment
  ON policy_environments (environment_id);

-- The encryption keys that a policy's key scoped capabilities apply
-- to. One of them is `encryption_key:wrap`, for the WrapKey /
-- UnwrapKey api, which only applies while the key holds is_kms.
-- Like the other grants, a row outlives the archive of its key, and
-- the purge deletes it.
CREATE TABLE policy_encryption_keys (
  policy_id          UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  encryption_key_id  UUID NOT NULL REFERENCES encryption_keys(id) ON DELETE CASCADE,
  PRIMARY KEY (policy_id, encryption_key_id)
);

-- Likewise, for the cascade from an encryption key delete.
CREATE INDEX policy_encryption_keys_encryption_key
  ON policy_encryption_keys (encryption_key_id);

-- The providers that a policy's provider scoped capabilities apply
-- to.
CREATE TABLE policy_providers (
  policy_id    UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  provider_id  UUID NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
  PRIMARY KEY (policy_id, provider_id)
);

-- Likewise, for the cascade from a provider delete.
CREATE INDEX policy_providers_provider
  ON policy_providers (provider_id);

-- The roles a policy grants. `position` keeps the order the write
-- gave them, which the policy reads back. A role is expanded into
-- its capabilities at evaluation time, so an edit reaches every
-- policy granting it. A role that a policy grants cannot be
-- deleted.
CREATE TABLE policy_roles (
  policy_id  UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  role_id    UUID NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
  position   INT NOT NULL,
  PRIMARY KEY (policy_id, role_id)
);

-- Serves the lookups by role: a role's in-use check and the subset
-- rule of its edit.
CREATE INDEX policy_roles_role ON policy_roles (role_id);

-- Secret mappings: how one environment resolves names through a
-- provider. A mapping holds the remote location: the mode, the
-- path, and the field. An environment can hold several. A name that
-- no local secret resolves falls through them in position order,
-- and the first match wins. Mappings are configuration: a delete
-- removes them directly, without an archive, like policies. Purging
-- their provider or their environment deletes them.
CREATE TABLE secret_mappings (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  environment_id  UUID NOT NULL
    REFERENCES environments(id) ON DELETE CASCADE,
  provider_id     UUID NOT NULL
    REFERENCES providers(id) ON DELETE CASCADE,
  -- The mapping's place in the environment's fallback chain,
  -- ascending. created_at breaks ties.
  position        BIGINT NOT NULL DEFAULT 0
    CONSTRAINT secret_mappings_position_nonneg
    CHECK (position >= 0),
  -- How names map onto the remote store. Map: one remote secret
  -- holds all names as a map. Path: one remote secret per name,
  -- under `path`.
  mode            TEXT NOT NULL DEFAULT 'Map'
    CHECK (mode IN ('Map', 'Path')),
  -- Vault: the KV v2 location 'mount/sub/path'. Barbican: the name
  -- of the secret holding the map (Map mode), or the prefix of each
  -- name (Path mode). Cicada (Map mode only): the remote
  -- environment, by id or path.
  path            TEXT NOT NULL DEFAULT '',
  -- Path mode, Vault only: the key within each fetched KV secret
  -- holding the value.
  field           TEXT,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL
);

-- Mapping names are unique within their environment, like secret
-- names. The index also serves the lookups by environment.
CREATE UNIQUE INDEX secret_mappings_environment_name
  ON secret_mappings(environment_id, name);
CREATE INDEX secret_mappings_provider
  ON secret_mappings(provider_id);
CREATE INDEX secret_mappings_name_trgm
  ON secret_mappings USING GIN (name gin_trgm_ops);

-- The Mogh supporter key (mogh_supporter), which an admin sets over
-- the supporter api. It is not a config setting. The table holds
-- one row. The key includes its instance private key, so it is an
-- app secret: it rests in an envelope under the app key, like the
-- users' TOTP secrets, and moves with them when the app key
-- changes.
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
-- icon's size, whether the icon stands alone without the name, and
-- whether icon and name replace the CICADA home button. An admin
-- sets it over the supporter api, and every user's browser reads
-- it. The table holds one row. Nothing in it is secret, so it is
-- stored as it is. An uploaded icon is in it as a data url of up to
-- about 350 KB. It outlives the key: the UI shows it only for a key
-- it verified.
CREATE TABLE supporter_branding (
  id          INTEGER PRIMARY KEY
    CONSTRAINT supporter_branding_singleton CHECK (id = 1),
  branding    JSONB NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

-- The audit trail: one row per api request that writes, or whose
-- read reveals protected content. A row records who made the
-- request (the actor), when, and what it did (the method and the
-- resource addressed). A request addressing several resources, such
-- as a batch delete, produces one row per resource. So a filter by
-- target finds every operation that touched a resource.
--
-- Actor and target are snapshots, not foreign keys. Audit rows
-- outlive the resources they mention, so deleting a user or a
-- filesystem never cascades here. Payloads are never stored: secret
-- values and file contents must not leak into the trail.
CREATE TABLE logs (
  id           UUID PRIMARY KEY,
  -- A delete of an archivable resource records 'Archive' when the
  -- request archived it and 'Delete' when it removed it
  -- permanently, decided at record time (audit.rs). 'Login' rows
  -- are the logins the auth server reports (auth/audit.rs).
  operation    TEXT NOT NULL CHECK (operation IN
    ('Read', 'Create', 'Update', 'Archive', 'Delete', 'Login')),
  -- The request method, eg. 'CreateSecret'.
  method       TEXT NOT NULL,
  -- 'System' is Cicada's own work outside any request, such as the
  -- startup sync of the workload users. It is not a credential. Its
  -- rows carry the nil actor_id, the actor_name 'Core', and the ip
  -- 0.0.0.0.
  actor_type   TEXT NOT NULL
    CHECK (actor_type IN
      ('User', 'Device', 'OnboardingKey', 'RecoveryKey', 'System')),
  actor_id     UUID NOT NULL,
  -- The username or device name at request time.
  actor_name   TEXT NOT NULL,
  -- The client ip the request came from: the socket peer, or the
  -- forwarded client address when the peer is a trusted proxy. The
  -- source ip whitelists check the same ip. A device's websocket
  -- requests carry the ip its connection was opened from.
  ip           INET NOT NULL,
  -- The resource the request addressed, if any: its kind, with its
  -- id, its name, or both, depending on how the request referenced
  -- it. The kind is an enum like every other (the LogTargetKind
  -- strings). Audit rows outlive code versions: 90 days by default,
  -- and forever with the retention off. So a migration renaming or
  -- dropping a variant must also map the old rows, or the logs
  -- listing would fail on them.
  target_type  TEXT CHECK (target_type IN ('Filesystem', 'Node',
    'Secret', 'Environment', 'Provider', 'SecretMapping',
    'LoginProvider', 'TrustedIssuer', 'EncryptionKey', 'Checkpoint',
    'Policy', 'Role', 'User', 'Device', 'OnboardingKey',
    'RecoveryKey', 'ApiKey', 'ApiToken', 'SigningKey')),
  target_id    UUID,
  target_name  TEXT,
  -- A row targeting a node carries the node's filesystem. So the
  -- ListLogs target filter (target_id OR target_filesystem) finds
  -- all node activity under a filesystem, and a row targeting a
  -- Filesystem always means the request addressed the filesystem
  -- itself.
  target_filesystem  UUID,
  -- The environments a row concerns:
  --
  -- * the environment of a secret target;
  -- * the environments of an interpolated file read, expanded to
  --   the ancestors they inherit (root first), in the order the
  --   read applied them;
  -- * the ancestors of an environment export or Vault map read that
  --   inherits. The environment itself is the target.
  --
  -- The first column holds the ids. An element is NULL when no
  -- active environment matched the reference at record time. The
  -- second holds, in parallel, their paths at that time, or the
  -- reference as the request gave it where nothing matched. It is a
  -- snapshot, like target_name. Both are NULL on a row concerning
  -- no environment: a plain file read, or a write to anything but a
  -- secret. The ListLogs target filter matches the ids, so a filter
  -- by environment finds the requests on its secrets and the reads
  -- that revealed them.
  target_environments       UUID[],
  target_environment_names  TEXT[],
  -- The error message of a failed request, NULL on success. The
  -- failed filter of ListLogs splits on it.
  error        TEXT,
  -- When the credential issued by a Login row expires: after the
  -- ttl of the session jwt, or after the rule ttl of a workload
  -- exchange, capped at the jwt's. It is stamped at grant time, so
  -- a later edit of the rule or the config never moves it.
  -- Disabling the rule or its issuer cuts access off earlier. Only
  -- Login rows carry it.
  login_expires_at  TIMESTAMPTZ,
  CONSTRAINT logs_login_expires CHECK (
    login_expires_at IS NULL OR operation = 'Login'
  ),
  -- Windowed read dedupe. Repeated successful reads of the same
  -- resource by the same client collapse into one row, whose count
  -- increments and whose updated_at tracks the latest read. Such
  -- rows are keyed by read_window: the record time, truncated to
  -- the dedupe window (db/query/log.rs). So a burst of reads
  -- produces at most one row per window. Writes and failed reads
  -- keep one row per request, with a NULL read_window: every
  -- failure is worth its own row.
  count        BIGINT NOT NULL DEFAULT 1,
  read_window  TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL,
  updated_at   TIMESTAMPTZ NOT NULL
);

-- The list orders by created_at, newest first, as a backward scan
-- of this ascending index. A descending single column index would
-- take every insert on its leftmost leaf and split it 50/50. The
-- index also serves the retention prune and the dashboard's
-- activity windows. The actor and target filters narrow the list,
-- so their indexes carry the sort too.
CREATE INDEX logs_created_at ON logs(created_at);
CREATE INDEX logs_actor ON logs(actor_id, created_at DESC);
CREATE INDEX logs_target ON logs(target_id, created_at DESC)
  WHERE target_id IS NOT NULL;
-- Serves the target_names filter. A login through a provider from
-- Cicada's config file is recorded and listed by name, since such a
-- provider has no row.
CREATE INDEX logs_target_name ON logs(target_name, created_at DESC)
  WHERE target_name IS NOT NULL;
-- Serves a filter by target kinds alone, without a narrower target
-- or actor filter (`target_type = ANY($kinds)`). A rare kind on a
-- large trail would otherwise walk logs_created_at past everything
-- else.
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
-- Serves the ips filter (`ip <<= ANY($ranges)`). It is GiST with
-- inet_ops, not a btree. A btree only turns `<<=` into an index
-- range for a single constant network. GiST serves the array form
-- with a bitmap scan, one index search per range.
CREATE INDEX logs_ip ON logs USING GIST (ip inet_ops);
-- Serves the sort by method: by method, then newest first within a
-- method. `logs` is the busiest table, kept for
-- audit_log_retention_days and forever at 0. Without this index
-- every page sorted by method would be a full scan and a top-N
-- sort. The index matches the ascending sort exactly. The
-- descending sort walks it backwards. That orders the methods right
-- but reverses created_at within each method, so the first page
-- reads and sorts the whole group of its method. That is cheap
-- while no method dominates the table, and it is the price of
-- keeping a single index here.
CREATE INDEX logs_method ON logs (method, created_at DESC);
-- Serves the Logins tab (ListLogs with operation = 'Login'). Logins
-- can be a sliver of the trail, and a walk of logs_created_at would
-- read past all the rest. Ascending, like logs_created_at.
CREATE INDEX logs_login ON logs(created_at) WHERE operation = 'Login';
-- Serves the failed requests (ListLogs with failed = true), which
-- the dashboard counts as errors. They are a sliver of the trail
-- too. Ascending, like logs_created_at. The successful requests are
-- the bulk of the trail and walk logs_created_at.
CREATE INDEX logs_failed ON logs(created_at) WHERE error IS NOT NULL;
-- Serves the writes of the trail, newest first (ListLogs with the
-- operations Create, Update, Archive, and Delete), which the UI's
-- topbar notifications poll. On an instance that its devices mostly
-- read from, the writes are a sliver of the trail too. Ascending,
-- like logs_created_at.
CREATE INDEX logs_writes ON logs(created_at)
  WHERE operation IN ('Create', 'Update', 'Archive', 'Delete');

-- The text the terms filter matches: the method, who made the
-- request, what it addressed, from where, and the error message of
-- a failed one. So a term can narrow the failures to one kind of
-- error. host() gives the bare address, without a /32 suffix. The
-- error is the request's whole cause chain, uncapped, and can hold
-- a provider's response body. Only its first 1024 characters are
-- searchable. That holds the message a caller saw, and bounds what
-- each failed row adds to the trigram index.
--
-- The text is computed, not stored. A stored column would repeat
-- these columns in every row, about a fifth of the row's size, and
-- every listing would read it back. The index below holds the
-- trigrams. A filter computes the text by the same call
-- (query::log), so the planner matches it to the index. The body is
-- a standard SQL body, so its functions are bound at creation, like
-- those of log_environments_digest below.
CREATE FUNCTION log_search_text(
  method TEXT, actor_name TEXT, target_name TEXT, ip INET, error TEXT
) RETURNS TEXT
LANGUAGE sql IMMUTABLE PARALLEL SAFE
RETURN method || ' ' || actor_name || ' ' || coalesce(target_name, '')
  || ' ' || host(ip) || ' ' || left(coalesce(error, ''), 1024);

-- Serves the terms filter (see the trigram indexes at the top).
CREATE INDEX logs_search_trgm ON logs USING GIN (
  log_search_text(method, actor_name, target_name, ip, error)
    gin_trgm_ops
);

-- A fixed-size stand-in for target_environments in the read dedupe
-- key: the sha256 of the ids in order, joined by ','. A NULL
-- element, an unresolved reference, digests as 'null'. That is
-- never the text of a uuid, so it stays distinct from any id and
-- from an absent element. The digest is kept as its 32 raw bytes,
-- half the size of its hex text. An empty array digests ''. A NULL
-- array is NULL, so NULLS NOT DISTINCT groups the rows concerning
-- no environment.
--
-- The raw array cannot be the key. An interpolated read may name
-- any number of environments, expanded to their ancestors, and a
-- btree entry is capped at about 2.7 kB. Past that the insert fails
-- (54000), and the audit row of the read with it.
--
-- The function is IMMUTABLE, as an index expression must be.
-- array_to_string and convert_to are only STABLE in general: the
-- output of an element type can depend on settings, and a
-- conversion on the database encoding. The text of a uuid is fixed
-- ASCII and sha256 is IMMUTABLE, so for UUID[] the result depends
-- on the argument alone. It is sha256 rather than md5 because
-- Postgres builds in FIPS mode refuse md5, which would fail the
-- audit insert of every deduplicated read.
--
-- Declared IMMUTABLE over a STABLE body, the function is never
-- inlined by the planner. So the index and the ON CONFLICT arbiter
-- of create_log both match the call itself, and create_log names
-- this exact expression. The body is a standard SQL body: its
-- functions are bound at creation, and no search_path at call time
-- can change them. Index maintenance runs under a restricted one.
CREATE FUNCTION log_environments_digest(ids UUID[]) RETURNS BYTEA
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
RETURN sha256(convert_to(array_to_string(ids, ',', 'null'), 'UTF8'));

-- The arbiter of create_log's INSERT .. ON CONFLICT upsert. NULLS
-- NOT DISTINCT makes NULL target columns compare equal. So reads
-- without a target, and references by id only or by name only,
-- dedupe too instead of always inserting.
--
-- The interpolated environments are part of the key, as their
-- digest (log_environments_digest above). Reading the same file
-- with a different set of environments reveals different secrets,
-- so it gets its own row. The client ip is part of the key too. The
-- same client reading from a second address gets a second row, so a
-- new source address never hides in the count of another row.
--
-- Every part of the key is bounded. The digest has a fixed size,
-- create_log caps target_name at 1 kB (MAX_LOG_TARGET_NAME_BYTES in
-- db/query/log.rs), and the method is one of the api's request
-- names.
CREATE UNIQUE INDEX logs_read_dedupe ON logs (
  actor_id, method, target_type, target_id, target_name,
  log_environments_digest(target_environments), ip, read_window
) NULLS NOT DISTINCT
WHERE read_window IS NOT NULL;

-- updated_at is set by the database on every UPDATE, so a query
-- cannot forget to bump it. The stamp is user-visible: Periphery
-- shows a node's updated_at as the file's mtime. The updated_at of
-- a node or secret is also Periphery's content cache key and an
-- input of GetEnvironmentsFingerprint. So every content write must
-- move it. A rewrap or a cipher conversion changes no content and
-- must not (envelope_bump_updated_at below).
--
-- A cipher conversion (encryption::conversion) re-encrypts
-- unchanged contents under a fresh data key and nonce. No trigger
-- can tell that from a content write without decrypting. So its
-- writes say it themselves: each sets `cicada.cipher_conversion`
-- for its own transaction (query::conversion), and the triggers
-- below keep the row's stamp when only the envelope changed.

CREATE FUNCTION bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

-- The tables holding a credential envelope, login providers and
-- trusted issuers, bump updated_at on every UPDATE except a rewrap
-- of the credential, like the envelope tables
-- (envelope_bump_updated_at below). A key rotation moves the
-- wrapped data key onto another master key, over the same
-- ciphertext and nonce, and changes nothing else. That is no change
-- of the row. A cipher conversion of the credential is none either
-- (see above). The rows are small, so they are compared whole, as
-- json. The providers table applies the same rule in
-- providers_bump_updated_at below.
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
-- users.workload_subject is telemetry: which workload used the user
-- last. Every token exchange rewrites it, and many repositories and
-- refs can match one rule. It is not a change of the user. Like
-- devices.last_seen_at below, a write touching only it does not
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
-- hook_runs rows are only inserted and pruned. The trigger is there
-- because the rule is uniform: every table with updated_at has it,
-- which schema_checks enforces.
CREATE TRIGGER hook_runs_updated_at
  BEFORE UPDATE ON hook_runs
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
-- devices.last_seen_at is telemetry, not a change of the device. A
-- write touching only it does not bump updated_at, which the UI
-- shows as when the device was last modified. The trigger compares
-- the row without the telemetry column, like the filesystem and
-- provider triggers below. So a column added later bumps updated_at
-- by default.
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
-- The sync status columns are telemetry too:
-- filesystems.synced_commit, last_sync, and last_error, and
-- providers.last_sync. The provider poll writes them every cycle.
-- An unconditional bump would make "last modified" wrong for
-- sourced filesystems and their providers.
--
-- Like the devices trigger, these two compare the row without the
-- status columns. A column added later bumps updated_at by default,
-- and only a new status column needs adding to the exclusion. A
-- rewrap or a cipher conversion of a provider's credential is no
-- change either (credential_bump_updated_at above). A provider's
-- updated_at goes into the fingerprint of every environment mapped
-- through it, so a bump would make remote Cicadas and devices
-- render them all again for nothing.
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
-- The envelope tables (secrets, nodes, checkpoints) bump updated_at
-- on every UPDATE except the three below. Every other UPDATE bumps,
-- one changing nothing included.
--
-- * A rewrap moves a row's envelope onto another master key: it
--   writes a new wrapped data key over the same ciphertext. The key
--   rotations do this (rewrap_data_key_if): key-wide,
--   environment-wide, and filesystem-wide ones, moved subtrees, and
--   the checkpoints moving with their secret or file. So does
--   UpdateCheckpointEncryptionKey. The contents are unchanged. A
--   bump would make devices fetch every rotated secret and file
--   again, and move the environments' fingerprints, for nothing. A
--   rewrap is told apart without reading the data: the wrapped data
--   key changes while the nonce of the ciphertext does not, and no
--   other column changes. Every encryption of contents draws a
--   fresh data key and nonce, whether a content write or a rotation
--   re-encrypting them.
-- * A cipher conversion draws a fresh nonce, like a content write.
--   It is told apart by the `cicada.cipher_conversion` setting of
--   its transaction (see above). The stamp is kept when only the
--   envelope changed.
-- * A node's synced marker set or cleared alone. The release of a
--   source clears every marker of the filesystem
--   (filesystem_source.rs). A bump would make devices fetch the
--   whole tree again, though no contents changed.
--
-- The rows are compared as copies with updated_at, the key half of
-- the envelope, and the ciphertext with its nonce cleared. A
-- comparison including the ciphertext would detoast it: a whole
-- file per rewrapped row.
CREATE FUNCTION envelope_bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS
$$
DECLARE
  new_row RECORD;
  old_row RECORD;
BEGIN
  -- Nested, because an expression naming synced_oid only plans on
  -- nodes.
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

-- No write adds a reference to an archived encryption key. A key is
-- archived only while no active item references it. The in-use
-- check of batch_delete_encryption_keys_checked decides that with
-- the key row locked FOR UPDATE. An archived key is not loaded
-- until it is restored, so data newly stored under it would read as
-- uninitialized.
--
-- A write checks its key before its transaction, because the data
-- is encrypted first. A provider sync encrypts a whole chunk from
-- its listing. The foreign key does not close that gap. Its
-- reference check takes a FOR KEY SHARE lock, waits out an archive
-- holding the key row, and then passes on the archived row, which
-- still exists.
--
-- This trigger takes the same lock and reads the row the lock was
-- granted on. Under READ COMMITTED a lock that waited returns the
-- row as the archive left it. So one of two things happens. A write
-- that locks the key first is an active reference, which the
-- archive's in-use check waits for and sees. A write that follows
-- the archive is refused: a 409 on 'encryption_key_active', through
-- conflict_on_unique_violation.
--
-- The trigger guards every column naming the key that data or a
-- credential rests under: secrets, nodes, checkpoints, the default
-- keys of environments and filesystems, the providers' credentials,
-- the app secrets, and the shares of Split keys. It runs on an
-- insert and on a row moving onto another key. A write keeping its
-- row's key adds no reference: the archive required that row
-- archived or moved off first. A restore moves no key and checks
-- its keys itself (ensure_keys_active).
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
  -- The WHERE has no `archived` filter. A row filtered out on the
  -- statement's snapshot is never locked, so the wait and the read
  -- after it would not happen.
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
