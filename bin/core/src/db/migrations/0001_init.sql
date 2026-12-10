-- This migration makes the schema of the Cicada database.
--
-- Because the resource ids are UUIDv7 values, a sort by id is also
-- a sort by creation time. The API shows the ids in the TypeID
-- format (`fs_01m0grvwgbn2n1ewgh7scsdrec`). Refer to
-- cicada_client::entities::typeid.
--
-- PostgreSQL 15 or newer is necessary for this migration, because
-- logs_read_dedupe uses NULLS NOT DISTINCT.
--
-- These structures occur many times in the schema:
--
-- * Archive before delete (`archived`). The first delete request
--   sets the column. Then the usual queries do not show the row.
--   The second delete request removes the row permanently. A name
--   is unique only for the active rows (partial unique indexes). An
--   archived row does not prevent a new row or a restored row with
--   the same name.
-- * Encrypted envelopes. An envelope is a wrapped data key and the
--   ciphertext. Four columns contain it (`*_key`, `*_key_nonce`,
--   `*_data`, `*_data_nonce`). One more column identifies the
--   encryption key that wraps the data key. If the envelope is
--   optional, a CHECK makes sure that all the columns are set or
--   that none is set. The columns contain the text form of
--   mogh_encryption (base64url). Only `data_data` of nodes,
--   secrets, and checkpoints contains bytes (refer to
--   nodes.data_data).
-- * Encryption key indexes (`*_encryption_key`). They are for the
--   RESTRICT check of a key purge, the in-use check of a key, and
--   the rotation lists.
-- * Trigram indexes (`*_trgm`). They are for the name searches,
--   because a btree index cannot do them. The name searches are the
--   `terms` filter of the List* requests, and the substring search
--   and the similarity search of the Search request. The filter is
--   one `name ILIKE $n` clause for each term, because Postgres
--   cannot use an index for `ILIKE ALL(array)`. A table has no
--   trigram index if a different index selects the rows of its list
--   first.
-- * Source IP whitelists (`cidr_whitelist`). They contain CIDR
--   ranges and IP addresses. An empty whitelist accepts all IP
--   addresses.
-- * Config columns (`config`). A config column contains a JSON
--   object with settings of the row. Cicada gives the object a type
--   (db::config). A new field of that type is a new setting, and a
--   migration is not necessary.
--
-- Most settings are usual columns. A config column is only for
-- these settings:
--
-- * A setting that is applicable to only some rows, for example to
--   the providers of one kind.
-- * A setting that a maintenance release of a previous version
--   adds. Because such a release cannot contain a migration, the
--   tables that will possibly get settings have the column from the
--   start. It is empty until the first setting.
--
-- These conditions are applicable to each config column. The
-- database only makes sure that the value is an object. A write
-- request merges its fields into the stored object. Cicada stores
-- no null values. If a field is missing, Cicada reads its default
-- value.

-- pg_trgm is a trusted extension that Postgres includes.
-- The CREATE privilege on the database is necessary to install it. 
-- The owner of the database has this privilege.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- The compatibility level of the schema. Cicada reads it at startup
-- to know if it can use this database. Migrations go forward only.
-- After an upgrade, the database is newer than the previous Cicada
-- version.
--
-- Most migrations let the previous version continue to operate, and
-- they keep the level. A migration increases the level if a
-- previous version must not use the database after it. Cicada does
-- not start if the level of the database is higher than the level
-- of that Cicada version (db::SCHEMA_COMPAT). Refer to the README
-- in this directory for the rules.
CREATE TABLE schema_compat (
  id     INTEGER PRIMARY KEY
    CONSTRAINT schema_compat_singleton CHECK (id = 1),
  level  INTEGER NOT NULL
);

INSERT INTO schema_compat (id, level) VALUES (1, 1);

-- Encryption keys. These are the master keys that wrap the data
-- keys of the envelopes. The kind tells where the key material is:
--
-- * Memory: an operator enters the key material at each startup.
--   Cicada does not store it.
-- * Disk: in a key file on the Cicada host, at `path`.
-- * Database: in the row, in `key`.
-- * External: in a KMS. Cicada connects to the KMS through a
--   provider (refer to `providers`), and the kind of the provider
--   tells which KMS it is. The row contains only the location of
--   the key on the provider, in `key`. That is the blob that OvhKms
--   wrapped, the Barbican secret ref, or the Vault KV path.
-- * Split: in shares, one for each part. A part is a different key.
--   Each share is in an envelope that its part encrypts (refer to
--   encryption_key_parts).
CREATE TABLE encryption_keys (
  id                      UUID PRIMARY KEY,
  name                    TEXT NOT NULL,
  kind                    TEXT NOT NULL CHECK (kind IN
    ('Memory', 'Disk', 'Database', 'External', 'Split')),
  -- The AEAD cipher that the key encrypts with. Each ciphertext has
  -- a format marker that identifies its cipher. This lets Cicada
  -- decrypt data that a different cipher encrypted. A change of the
  -- cipher starts a cipher conversion: Cicada encrypts all the data
  -- of the key again with the new cipher, one row at a time
  -- (encryption::conversion).
  cipher                  TEXT NOT NULL DEFAULT 'XChaCha20Poly1305'
    CHECK (cipher IN ('XChaCha20Poly1305', 'Aes256Gcm')),
  -- TRUE while a cipher conversion to `cipher` is not completed.
  --
  -- * An update request that changes the cipher sets the flag. An
  --   update request that sends the same cipher while the flag is
  --   set does the conversion again. If the flag is not set, a
  --   request with the same cipher has no effect.
  -- * A conversion clears the flag when all the data of the key
  --   uses `cipher`.
  -- * While the flag is set, the key entity shows the number of
  --   remaining items (`unconverted_items`). To count them, Cicada
  --   reads all the data of the key. When the flag is not set, a
  --   read of the key does not do this.
  -- * Data that a rotation moves to the key subsequently keeps its
  --   cipher, because a rotation only rewraps the data key. This
  --   does not set the flag. The next conversion converts that
  --   data.
  cipher_pending          BOOLEAN NOT NULL DEFAULT FALSE,
  key                     TEXT,
  -- A random value (base64url), and the same value encrypted with
  -- the key, without associated data. Each load of the key uses
  -- them to make sure that the key material is correct. A change of
  -- the cipher first does this check with the loaded key. Then it
  -- encrypts the value again with the new cipher
  -- (encryption::conversion).
  verification            TEXT NOT NULL,
  verification_encrypted  TEXT NOT NULL,
  verification_nonce      TEXT NOT NULL,
  -- Disk: the path of the key file on the Cicada host. The file
  -- contains the key in base64.
  path                    TEXT,
  -- External: the provider that has the connection data and the
  -- credential. An External key always has a provider, and a key of
  -- a different kind has none. The statement that adds the foreign
  -- key is after the `providers` table, because that table refers
  -- to this table for its bootstrap key.
  provider                UUID,
  CONSTRAINT encryption_keys_provider_by_kind CHECK (
    (kind = 'External') = (provider IS NOT NULL)
  ),
  -- External keys on an OvhKms provider: the id (UUID) of the
  -- remote service key that wraps the master key. Each key has its
  -- service key id, and different service keys can wrap the keys on
  -- one provider. External keys on a Cicada provider: the id or the
  -- name of the remote encryption key. The WrapKey request of that
  -- key wrapped the master key.
  key_id                  TEXT,
  -- The key material of a Split key is the shares of its parts
  -- (encryption_key_parts). The row of a Split key has no key, no
  -- file, and no location.
  CONSTRAINT encryption_keys_split_fields CHECK (
    kind <> 'Split' OR (key IS NULL AND path IS NULL AND key_id IS NULL)
  ),
  -- The default key. Cicada encrypts new data with it when a
  -- request does not select a key. A maximum of one key has the
  -- flag (refer to encryption_keys_single_default). If no key has
  -- it, the active key with the earliest created_at is the
  -- default. Thus a new key does not become the default. The
  -- archive of the key clears the flag.
  is_default              BOOLEAN NOT NULL DEFAULT FALSE,
  -- The app key. This key encrypts the app secrets. The app secrets
  -- are the user TOTP secrets, the client secrets of stored login
  -- providers, the reviewer credentials of trusted issuers, and the
  -- supporter key.
  --
  -- * A key of each kind can have the flag. For a Memory key, the
  --   operator makes that decision. After a restart, a Memory key
  --   is not available until the operator enters it. During that
  --   time, a TOTP login is only possible with a recovery code, and
  --   the stored login providers are disabled.
  -- * When an admin selects a key, Cicada moves all the app secrets
  --   to it.
  -- * A maximum of one key has the flag (refer to
  --   encryption_keys_single_app). If no key has it, the default
  --   key encrypts the new app secrets if it loads without an
  --   operator (refer to encryption_key_self_loading). If it does
  --   not, the active key with the earliest created_at that loads
  --   without an operator encrypts them.
  -- * The archive of the key clears the flag.
  is_app                  BOOLEAN NOT NULL DEFAULT FALSE,
  -- TRUE if the WrapKey request and the UnwrapKey request can use
  -- the key. Other Cicadas wrap their master keys with it through
  -- their Cicada providers, and this Cicada is their KMS. A client
  -- must have `encryption_key:wrap` on the key, and Cicada records
  -- each request in the audit log.
  --
  -- `encryption_key:custody` is necessary to set or clear the flag.
  -- There is no limit to the number of keys with the flag. The flag
  -- stays when the key is archived. WrapKey and UnwrapKey reject an
  -- archived key, and they accept the key again after its restore.
  is_kms                  BOOLEAN NOT NULL DEFAULT FALSE,
  -- The archive of a key is only possible while no active item
  -- refers to it. Cicada does not load an archived key until its
  -- restore. Archived items continue to refer to the key. The
  -- RESTRICT foreign keys prevent the purge of the key until the
  -- purge of those items. The restore of those items is not
  -- possible before the restore of the key.
  archived                TIMESTAMPTZ,
  -- The archive clears the two flags in the same statement. A flag
  -- write can occur at the same time as the archive. This CHECK
  -- prevents such a write on the archived row.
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

-- Providers. A provider is a connection to an external system.
-- Encryption keys, secret mappings, and filesystems get to that
-- system through a provider. A provider has an endpoint and one
-- credential. The kind tells which system it is, and which
-- resources can use it:
--
-- * OvhKms, an OVHcloud KMS domain: encryption keys.
-- * Barbican, an OpenStack Key Manager: encryption keys and
--   secrets.
-- * Vault, a Vault or an OpenBao: encryption keys and secrets.
-- * Cicada, a different Cicada: encryption keys, secrets, and
--   filesystems. The encryption keys use its WrapKey request and
--   its UnwrapKey request (refer to encryption_keys.is_kms).
-- * Git, a git host: filesystems.
--
-- One credential is for all the keys, mappings, and filesystems on
-- the provider. As a result, a rotation of the credential changes
-- one row. A key rotation that makes a new key on the same KMS also
-- changes one row. The write API rejects a resource on a provider
-- if the kind of the provider is not for that resource.
--
-- There are three possible sources of the credential:
--
-- * Files on the Cicada host. The row contains their paths
--   (`token_path`, `certificate_path`).
-- * The credential envelope. A bootstrap key of each kind can
--   encrypt it. With a Memory or Disk bootstrap key, an attacker
--   who reads the host disk gets no credential and no master key
--   material. With a Database bootstrap key, access to the database
--   is sufficient.
-- * A workload identity (`jwt_path`). Then Cicada stores no
--   credential.
--
-- If the bootstrap key is an External key, the provider is behind a
-- different provider in a chain (key -> provider -> bootstrap key
-- -> ...). Cicada loads the chain only when it is necessary. The
-- chain must stop at a key that is not External, and Cicada rejects
-- a loop (refer to ensure_acyclic_key_chain).
CREATE TABLE providers (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  kind            TEXT NOT NULL CHECK (kind IN
    ('OvhKms', 'Barbican', 'Vault', 'Cicada', 'Git')),
  -- Git: the base https URL, or a local path prefix. The repository
  -- path follows it. Cicada: the base URL of the remote Cicada.
  -- Other kinds: the REST endpoint of the service.
  endpoint        TEXT NOT NULL,
  -- The connection settings other than the endpoint. Only some
  -- kinds accept each setting. The settings are:
  --
  -- * the login endpoint
  -- * the id of the OVH KMS domain
  -- * the public id of the credential
  -- * the Vault namespace, the Vault mounts, and the Vault JWT role
  -- * the federated login of Keystone
  -- * the secret cache TTL.
  --
  -- This is a config column, and db::config::ProviderConfig is its
  -- type. That type has the documentation of each field and tells
  -- which kinds accept the field.
  --
  -- The data that follows stays in columns. CHECKs connect the
  -- credential sources to each other and to the envelope. The query
  -- of the poller filters by the poll interval.
  config          JSONB NOT NULL DEFAULT '{}'
    CONSTRAINT providers_config_object
    CHECK (jsonb_typeof(config) = 'object'),
  -- The path of the token file of the workload identity on the
  -- Cicada host. The file contains a JWT that the platform supplies
  -- and rotates, for example a projected service account token of
  -- Kubernetes or a SPIFFE JWT-SVID. A Vault provider uses the
  -- token to log in at its auth mount, as a role. A Cicada provider
  -- exchanges the token at /auth/token of the remote Cicada. A
  -- Barbican provider sends the token to the federated login of
  -- Keystone. A provider with this file cannot have a different
  -- credential source (refer to providers_jwt_exclusive).
  jwt_path             TEXT,
  CONSTRAINT providers_jwt_kind CHECK (
    jwt_path IS NULL OR kind IN ('Vault', 'Cicada', 'Barbican')
  ),
  -- The paths of the credential files on the Cicada host. The token
  -- file contains one of these: the bearer token, the AppRole
  -- secret id, the application credential secret, the Cicada API
  -- secret or signing key, or the git https token. For OvhKms, the
  -- certificate file contains the mTLS access certificate in PEM
  -- format. The private key of the certificate is at the end of the
  -- same file or in the key file.
  token_path            TEXT,
  certificate_path      TEXT,
  certificate_key_path  TEXT,
  -- Only OvhKms uses a certificate. The write API rejects these
  -- files for the other kinds. This CHECK does the same for a
  -- manual write to the database.
  CONSTRAINT providers_certificate_kind CHECK (
    (certificate_path IS NULL AND certificate_key_path IS NULL)
    OR kind = 'OvhKms'
  ),
  -- The bootstrap key, and the credential envelope that it
  -- encrypts. The plaintext is a JSON object. It contains the parts
  -- that the kind uses: `token`, `certificate`, or the two. The
  -- certificate is the OvhKms mTLS certificate in PEM format, with
  -- its private key at the end.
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
  -- A provider with a workload identity has no credential. The
  -- write API makes sure of this. This CHECK does the same for a
  -- manual write to the database.
  CONSTRAINT providers_jwt_exclusive CHECK (
    jwt_path IS NULL OR (
      credential_data IS NULL AND token_path IS NULL
      AND certificate_path IS NULL AND certificate_key_path IS NULL
    )
  ),
  -- A provider must have a credential or a workload identity. Only
  -- a git host can have none, because a credential is not necessary
  -- for public repositories.
  CONSTRAINT providers_credential_required CHECK (
    kind = 'Git'
    OR credential_data IS NOT NULL
    OR token_path IS NOT NULL
    OR certificate_path IS NOT NULL
    OR jwt_path IS NOT NULL
  ),
  -- For the filesystems that sync from the provider.
  -- `poll_interval_secs` is the interval between automatic syncs,
  -- in seconds. `last_sync` is the time of the last automatic sync,
  -- and the poller uses it to schedule the next one. With an
  -- interval of 0, only the manual Refresh syncs the filesystems.
  -- With the maximum of 100 years, the poller can calculate with
  -- the interval and stay in range. The filesystem of each
  -- repository records the result of its sync.
  poll_interval_secs  BIGINT NOT NULL DEFAULT 300
    CONSTRAINT providers_poll_interval_range
    CHECK (poll_interval_secs BETWEEN 0 AND 3153600000),
  last_sync       TIMESTAMPTZ,
  -- The archive of a provider is only possible while no active
  -- encryption key is on it, because such a key cannot load without
  -- it. Archived keys continue to refer to the provider. The
  -- RESTRICT foreign key prevents its purge, and the restore of
  -- those keys is not possible before its restore. While the
  -- provider is archived, Cicada does not resolve its mappings and
  -- does not sync its filesystems. The configuration of the
  -- mappings and the filesystems stays. The purge deletes the
  -- mappings and releases the sources of the filesystems.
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

-- The shares of the Split keys, one row for each part. A row
-- contains the share that one part has of the master key of the
-- Split key. The share is in an envelope that the part encrypts.
-- The master key is the XOR of all the shares. The associated data
-- of the share is the row id after a domain prefix
-- (encryption::split).
--
-- The column of the part is `encryption_key`. This is the key that
-- encrypts the envelope, the same as in all the other tables with
-- an envelope. A rotation moves a share to a different key, and
-- that key then becomes the part. A cipher conversion encrypts the
-- share again. The refuse_archived_encryption_key trigger is on the
-- column.
--
-- A re-split replaces all the rows of the key in one transaction.
-- As a result, a load that reads the rows in one statement gets the
-- rows of one re-split only.
CREATE TABLE encryption_key_parts (
  id                UUID PRIMARY KEY,
  -- The Split key of the share. The purge of the Split key deletes
  -- its shares.
  split_key         UUID NOT NULL REFERENCES encryption_keys(id)
    ON DELETE CASCADE,
  -- The position of the part in the list of the parts.
  position          SMALLINT NOT NULL,
  -- The part. This is the key that encrypts the share. Its purge is
  -- not possible while a Split key, active or archived, has a share
  -- that it encrypts. Its archive is not possible while an active
  -- Split key has such a share (ENCRYPTION_KEY_IN_USE).
  encryption_key    UUID NOT NULL REFERENCES encryption_keys(id)
    ON DELETE RESTRICT,
  share_key         TEXT NOT NULL,
  share_key_nonce   TEXT NOT NULL,
  share_data        TEXT NOT NULL,
  share_data_nonce  TEXT NOT NULL,
  CONSTRAINT encryption_key_parts_position
    UNIQUE (split_key, position),
  -- If one key encrypts two shares, that key can decrypt the two
  -- shares. Then the Split key has one part less than it shows.
  CONSTRAINT encryption_key_parts_distinct
    UNIQUE (split_key, encryption_key),
  CONSTRAINT encryption_key_parts_not_self
    CHECK (encryption_key <> split_key)
);

CREATE INDEX encryption_key_parts_part
  ON encryption_key_parts (encryption_key);

-- The edges of the load chains: which key loads through which key.
-- The view includes active keys and archived keys. A key loads
-- through the bootstrap key of its provider, and a Split key loads
-- through each of its parts. Each query that goes through the load
-- chains follows these edges. encryption_key_chain follows them
-- forward. The query for the keys that load through a key follows
-- them in the opposite direction
-- (query::encryption_key_part::dependent_keys).
CREATE VIEW encryption_key_edges AS
  SELECT k.id AS from_key, p.encryption_key AS to_key
  FROM encryption_keys k
  JOIN providers p ON p.id = k.provider
  WHERE p.encryption_key IS NOT NULL
  UNION ALL
  SELECT kp.split_key, kp.encryption_key
  FROM encryption_key_parts kp;

-- The load chain of a key: all the keys that its load goes through.
-- The function includes active keys and archived keys.
--
-- The chain starts with the key and its provider. Then it continues
-- with the bootstrap key of the provider and the provider of that
-- key, until the chain stops. For a Split key, it continues through
-- each of its parts. A key is in the result one time, also if it is
-- on two paths. `UNION` removes each row that occurs again, and the
-- walk does not continue from it. As a result, the walk reads each
-- key one time, and a loop does not make it continue without end.
-- Two Split keys can have the same part, and then the number of
-- paths can become two times larger at each level. The time of
-- this walk increases with the number of keys, and not with the
-- number of paths.
--
-- The result does not tell if the chain has a loop (refer to
-- encryption_key_in_loop and encryption_key_chain_loops).
--
-- All of these use this one function: the loop trigger
-- (ensure_acyclic_key_chain), encryption_key_self_loading, the
-- login secret guards, and the first checks of the write API
-- (key_chain_reaches_provider, key_chain_reaches_key).
CREATE FUNCTION encryption_key_chain(start_key UUID)
RETURNS TABLE (key_id UUID, provider_id UUID)
LANGUAGE sql STABLE AS $$
  WITH RECURSIVE chain AS (
    SELECT k.id, k.provider FROM encryption_keys k
    WHERE k.id = start_key
    UNION
    SELECT k.id, k.provider FROM chain c
    JOIN encryption_key_edges e ON e.from_key = c.id
    JOIN encryption_keys k ON k.id = e.to_key
  )
  SELECT c.id, c.provider FROM chain c
$$;

-- TRUE if the key loads through itself, because it is on a loop.
-- The condition is that a key on its load chain has an edge to the
-- key. The function reads each key of the chain one time. The loop
-- trigger (ensure_acyclic_key_chain) uses it.
CREATE FUNCTION encryption_key_in_loop(id UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE AS $$
  SELECT EXISTS (
    SELECT 1 FROM encryption_key_chain($1) c
    JOIN encryption_key_edges e ON e.from_key = c.key_id
    WHERE e.to_key = $1
  )
$$;

-- TRUE if the load chain of the key has a loop. The loop can be
-- after the key, and then it does not include the key.
--
-- In a chain without a loop, the number of edges of a path is less
-- than the number of keys of the chain. A path with more edges goes
-- through a key two times. The function follows all the paths of
-- the chain until they have as many edges as the chain has keys.
-- It records a key one time for each length of a path to it, and
-- not one time for each path. If a path gets to that length, the
-- chain has a loop. encryption_key_self_loading uses the function.
CREATE FUNCTION encryption_key_chain_loops(start_key UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE AS $$
  WITH RECURSIVE size AS (
    SELECT count(*) AS keys FROM encryption_key_chain(start_key)
  ), walk AS (
    SELECT start_key AS id, 0::BIGINT AS depth
    UNION
    SELECT e.to_key, w.depth + 1 FROM walk w
    JOIN encryption_key_edges e ON e.from_key = w.id
    WHERE w.depth < (SELECT keys FROM size)
  )
  SELECT EXISTS (
    SELECT 1 FROM walk WHERE depth = (SELECT keys FROM size)
  )
$$;

-- TRUE if the key loads without an operator. The conditions are
-- that no key on its load chain is a Memory key or an archived key,
-- and that the chain has no loop. An operator must enter a Memory
-- key after each restart, Cicada does not load an archived key, and
-- a key on a loop waits for the load of that same key. The chain
-- includes the key, and, for a Split key, its parts and their
-- chains. When no app key is set, the fallback for new app secrets
-- selects only such a key.
CREATE FUNCTION encryption_key_self_loading(id UUID)
RETURNS BOOLEAN
LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM encryption_keys WHERE encryption_keys.id = $1)
    AND NOT EXISTS (
      SELECT 1 FROM encryption_key_chain($1) c
      JOIN encryption_keys k ON k.id = c.key_id
      WHERE k.kind = 'Memory' OR k.archived IS NOT NULL
    )
    AND NOT encryption_key_chain_loops($1)
$$;

-- The cipher that encrypted one layer of an envelope. The function
-- finds it from the length of the nonce. A nonce has 24 bytes for
-- XChaCha20-Poly1305 and 12 bytes for AES-256-GCM. In base64url,
-- that is 32 characters and 16 characters. The result is NULL if
-- there is no nonce, or if no known cipher uses that length.
--
-- In the text form, the format marker of the ciphertext also
-- identifies the cipher. The ciphertext in nodes, secrets, and
-- checkpoints has no marker, and Cicada reads its cipher from the
-- nonce length in the same way (db::payload). The nonce is a short
-- column in the row. Postgres stores the ciphertext of a file out
-- of line (TOAST), and a read of it gets a chunk for each row. If a
-- new cipher has the same nonce length as a different cipher, these
-- three tables must get a column for the cipher. The lists and the
-- counts of the cipher conversion use this function
-- (query::conversion).
CREATE FUNCTION nonce_cipher(nonce TEXT)
RETURNS TEXT
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
  SELECT CASE length(nonce)
    WHEN 32 THEN 'XChaCha20Poly1305'
    WHEN 16 THEN 'Aes256Gcm'
  END
$$;

-- Rejects a write that makes a load chain into a loop. An External
-- key loads through the credential of its provider. The credential
-- loads through the bootstrap key of the provider, and that key can
-- also be External (key -> provider -> bootstrap key -> ...). A
-- Split key loads through each of its parts. Each path must stop at
-- a key that does not load through a different key. A key in a loop
-- waits for the load of that same key, and the wait does not stop.
--
-- In the key table and the provider table, only an UPDATE can close
-- a loop, because no row points at a new row. A share row can also
-- close a loop on an INSERT, because a re-split makes new share
-- rows for a key that is not new. Each loop that a write closes
-- goes through the row of that write, and through one key of that
-- row. The check starts at that key. For a key, it is that key. For
-- a provider, it is its new bootstrap key. For a share, it is its
-- Split key. If that key loads through itself
-- (encryption_key_in_loop), the write closes a loop. The check
-- reads each key of the chain one time. Because the check includes
-- archived rows, a restore cannot make a loop.
--
-- The advisory lock ('KeyChain' in ASCII) makes the check wait for
-- all the other edge changes until their commit. Cicada operates at
-- READ COMMITTED. At that level, each statement of this volatile
-- function reads a new snapshot, which Postgres makes after the
-- lock. The database cannot accept two changes that each close one
-- half of a loop, because the second change sees the commit of the
-- first change.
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
  SELECT k.name INTO looped FROM encryption_keys k
  WHERE k.id = start_key AND encryption_key_in_loop(start_key);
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

-- TRUE if all the groups of a principal or a policy are in
-- `managed`. `managed` is the managed groups of an identity
-- capability. A group is in the managed groups if an entry is the
-- name of the group, or if the group is below a prefix entry. The
-- entry '<prefix>/*' includes the groups with the name
-- '<prefix>/...' at all depths. It does not include the group
-- '<prefix>'.
--
-- A row without groups is in no managed groups. Only a capability
-- on all groups is applicable to such a row. In that condition, the
-- query sends NULL as the parameter and does not use this function.
-- The filters of the lists use the function. permission::within
-- does the same check for one principal.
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
  -- The hash of the password. It is empty if the user has no
  -- password login.
  password           TEXT NOT NULL DEFAULT '',
  passkey            JSONB,
  -- The TOTP secret, which is an app secret
  -- (encryption_keys.is_app). The app key encrypts its envelope,
  -- with the user id as associated data. When the flag moves to a
  -- different key, the envelope moves with it. All the columns are
  -- NULL if the user has no TOTP.
  totp_encryption_key UUID
    REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  totp_key           TEXT,
  totp_key_nonce     TEXT,
  totp_data          TEXT,
  totp_data_nonce    TEXT,
  -- The bcrypt hashes of the TOTP recovery codes that are not used.
  -- An enrollment sets them and shows the codes one time. A
  -- recovery login removes one hash. The removal of TOTP removes
  -- all the hashes.
  totp_recovery_codes TEXT[] NOT NULL DEFAULT '{}',
  -- The time step (RFC 6238) of the last TOTP code that Cicada
  -- accepted for the user. Cicada rejects a code if its step is
  -- equal to or less than this value. This lets each code operate
  -- only one time, also after Cicada starts again. An enrollment
  -- and the removal of TOTP set the column to NULL.
  totp_last_step     BIGINT,
  -- TRUE if an external login does not include the second factor
  -- that the user has in Cicada. Then the second factor is the task
  -- of the provider. The external logins are the OIDC login, the
  -- GitHub login, the Google login, token exchange, and the JWT
  -- login of the Vault API. If the user sets the column to FALSE,
  -- the user must give the second factor after a provider login.
  -- Then token exchange rejects the user, because token exchange
  -- has no step for a second factor.
  external_skip_2fa  BOOLEAN NOT NULL DEFAULT TRUE,
  groups             TEXT[] NOT NULL DEFAULT '{}',
  -- An admin has all the capabilities on all the resources. An
  -- admin also has the permissions that no capability gives:
  --
  -- * to change other admins
  -- * to manage login providers and trusted issuers
  -- * to set paths on the Cicada host
  -- * to select the app key
  -- * to set the supporter key.
  admin              BOOLEAN NOT NULL DEFAULT FALSE,
  -- This whitelist is applicable to each login and each API request
  -- of the user.
  cidr_whitelist     TEXT[] NOT NULL DEFAULT '{}',
  -- Set on the user of a workload identity rule (refer to
  -- trusted_issuers). The values are the auth id of the trusted
  -- issuer and the auth id of its rule. Such a user operates only
  -- through the tokens with a short life that its workloads get by
  -- token exchange. Each exchange sets the groups of the rule on
  -- the user. The user cannot have a login credential, because such
  -- a credential continues to operate after the delete of the rule.
  -- The user is not an admin, and the policies for its groups give
  -- its access.
  workload_issuer    TEXT,
  workload_rule      TEXT,
  -- The subject (`sub`) of the last token that a workload exchanged
  -- for the user. It tells which repository, run, or service
  -- account used the user last.
  workload_subject   TEXT NOT NULL DEFAULT '',
  -- The login sessions that Cicada stopped. Cicada rejects a
  -- session JWT from before `sessions_valid_after` (401, not
  -- counted). But it accepts the JWT that has the SHA-256 (hex) in
  -- `sessions_kept`.
  --
  -- A change of the login methods of the user sets the two columns
  -- and keeps the session that makes the change. Such a change is a
  -- new password, a 2FA change, or the removal of a linked login.
  -- EndUserSessions sets the two columns and keeps no session.
  -- `sessions_valid_after` is NULL if Cicada stopped no session.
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
-- One user for each workload identity rule.
CREATE UNIQUE INDEX users_workload_rule
  ON users (workload_issuer, workload_rule)
  WHERE workload_issuer IS NOT NULL;
CREATE INDEX users_totp_encryption_key
  ON users (totp_encryption_key)
  WHERE totp_encryption_key IS NOT NULL;

-- The link between a user and the identity of the user at an
-- external login provider. Because an external id is unique only
-- for one provider, the key of the link is (provider_id,
-- external_id). The same id from a different provider does not find
-- this user.
CREATE TABLE external_logins (
  id           UUID PRIMARY KEY,
  user_id      UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  -- The auth id of the login provider. For a stored provider, it is
  -- login_providers.provider_id. For a provider from the Cicada
  -- config file, it is the reserved id 'oidc', 'github', or
  -- 'google'. Because of these reserved ids, the column cannot have
  -- a foreign key. The delete of a stored provider also deletes its
  -- links, in the same transaction.
  provider_id  TEXT NOT NULL,
  -- The kind of the provider at the time of the link. It is only
  -- for the display.
  kind         TEXT NOT NULL CHECK (kind IN ('Oidc', 'Github', 'Google')),
  external_id  TEXT NOT NULL,
  -- The groups that this link added to users.groups (OIDC group
  -- mapping). If the user had a group from a different source
  -- before the provider sent it, the link does not record that
  -- group. Cicada does not remove a group that the link did not
  -- record. Cicada removes the recorded groups in these conditions:
  --
  -- * at the next login in which the provider does not send the
  --   group
  -- * at the removal of the link
  -- * at the delete of the provider.
  --
  -- The groups that the user got in Cicada or through a different
  -- link stay.
  groups       TEXT[] NOT NULL DEFAULT '{}',
  created_at   TIMESTAMPTZ NOT NULL,
  updated_at   TIMESTAMPTZ NOT NULL,
  UNIQUE (user_id, provider_id),
  UNIQUE (provider_id, external_id)
);

-- The external login providers (OIDC, GitHub, Google) that the
-- admins manage through the auth API. This table does not contain
-- the providers from the Cicada config file.
--
-- The auth server controls the structure of the configuration.
-- Cicada stores it in `config` without a change: the
-- ExternalLoginProviderConfig JSON, which has a `kind` tag. But the
-- client secret is not in the JSON. Cicada removes it from the JSON
-- and stores it in the credential envelope as an app secret
-- (encryption_keys.is_app). The app key encrypts the envelope, and
-- the envelope moves with the flag. An admin cannot select a key
-- for a provider.
--
-- A provider without a client secret (a public OIDC client) has no
-- envelope and no key.
CREATE TABLE login_providers (
  id                     UUID PRIMARY KEY,
  -- The id that the auth server made for the provider. The links of
  -- the users contain it (external_logins.provider_id). The auth
  -- server does not use an id again. The id does not change, but
  -- the slug can change.
  provider_id            TEXT NOT NULL UNIQUE,
  name                   TEXT NOT NULL,
  -- The part of the login URL and the callback URL that identifies
  -- the provider (/auth/external/{slug}/callback). It contains
  -- lowercase letters, digits, and hyphens that are not adjacent,
  -- and the default is the name. The slug is unique in this table.
  -- The auth server also makes sure that it is different from the
  -- slugs of the providers in the Cicada config file. The slug can
  -- change, because the links of the users contain provider_id and
  -- not the slug.
  --
  -- A change of the slug also changes the redirect URI. Then the
  -- admin must set the new URI at the provider.
  slug                   TEXT NOT NULL,
  registration_disabled  BOOLEAN NOT NULL DEFAULT FALSE,
  config                 JSONB NOT NULL
    CHECK (config->>'kind' IN ('Oidc', 'Github', 'Google')),
  -- The TokenExchangeConfig JSON of the auth server. It tells if a
  -- client can exchange a token from the provider for a Cicada
  -- token (RFC 8693). The default '{}' disables the exchange.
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

-- The trusted issuers: the token issuers that Cicada accepts for
-- workload identity. The admins manage them through the auth API. A
-- machine gets a token from its platform, for example the OIDC
-- token of a CI job or a service account token of Kubernetes. The
-- machine exchanges that token for a Cicada token with a short
-- life. The rules of the issuer tell which tokens Cicada accepts.
-- Each rule has its user (users.workload_issuer,
-- users.workload_rule).
--
-- The auth server controls the structure. `config` contains the
-- full TrustedIssuer without a change, but not the reviewer
-- credential of a TokenReview issuer. The reviewer credential is
-- the bearer token that Cicada sends to the TokenReview API of the
-- cluster. Cicada removes it from the JSON and stores it in the
-- credential envelope as an app secret. It does the same for the
-- client secret of a login provider. All the other data of an
-- issuer is public: the issuer URL, the audiences, the claim
-- patterns, and the verification keys.
--
-- An issuer without a reviewer credential has no envelope and no
-- key. These are the issuers with a different keys source, and the
-- TokenReview issuers that use a device.
CREATE TABLE trusted_issuers (
  id                     UUID PRIMARY KEY,
  -- The id that the auth server made for the issuer. The users of
  -- its rules contain it. The auth server does not use an id again.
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
  -- The bcrypt hash of the secret of the key. Cicada does not store
  -- the secret.
  secret      TEXT NOT NULL,
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  expires_at  TIMESTAMPTZ,
  -- This whitelist is applicable to each request that uses the key,
  -- together with the whitelist of the user.
  cidr_whitelist TEXT[] NOT NULL DEFAULT '{}',
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL,
  UNIQUE (user_id, name)
);

-- There is no trigram index on `name`. The only name search is the
-- `terms` filter of the key list of one user. The (user_id, name)
-- unique index selects the keys of that user first. The Search
-- request does not include API keys. No query can use a trigram
-- index here. The same is correct for signing_keys.

-- The key pairs that users sign their requests with (the signing
-- keys of mogh_auth). The user keeps the private key and signs each
-- request. The Ed25519 signature (X-API-SIGNATURE) includes these
-- parts of the request: the host, the method, the path and query,
-- the timestamp, the nonce, and the body. Cicada stores only the
-- public key and uses it to make sure that the signature is
-- correct. Cicada has no data that can sign for the user.
--
-- Each Ed25519 key also has an ML-DSA-65 key, which the client
-- derives from the same private key. A hybrid request has a
-- signature of each key. The post_quantum column of the four
-- credential tables (signing_keys, device_public_keys,
-- onboarding_keys, recovery_keys) contains the fingerprint of the
-- ML-DSA-65 public key: the base64 of its SHA-256. A credential
-- with a fingerprint is enrolled. Cicada then refuses a request of
-- the credential that the ML-DSA-65 key of the fingerprint does not
-- sign too (signed_request_post_quantum_signatures sets if a
-- request with the Ed25519 signature alone is accepted). NULL is a
-- credential that is not enrolled. The first request that such a
-- credential signs with both keys enrolls it. That UPDATE only sets
-- a NULL fingerprint and never replaces one. A fingerprint is
-- removed only with its key: remove the key (or put a different key
-- in its place), and add it again. Cicada makes each recovery key
-- with its fingerprint. As a result, the column of recovery_keys is
-- NOT NULL, and no request enrolls a recovery key.
--
-- The conditions of api_keys are applicable here too. A name is
-- unique for one user. A key has an enabled flag, an expiry time,
-- and a source IP whitelist, which is applicable together with the
-- whitelist of the user.
CREATE TABLE signing_keys (
  id          UUID PRIMARY KEY,
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  -- The public key as base64 SPKI DER, in the canonical format that
  -- the request handshake makes. It is unique in this table.
  -- Through credential_public_keys, it is also unique across all
  -- the credential kinds.
  public_key  TEXT NOT NULL UNIQUE,
  -- The fingerprint of the ML-DSA-65 key of the public key (refer
  -- to the comment before this table), or NULL.
  post_quantum TEXT,
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  expires_at  TIMESTAMPTZ,
  -- This whitelist is applicable to each request that the key
  -- signs, together with the whitelist of the user.
  cidr_whitelist TEXT[] NOT NULL DEFAULT '{}',
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL,
  UNIQUE (user_id, name)
);

-- Tokens with a short life that Cicada makes from API keys and from
-- signing keys. CreateApiToken makes them from the two kinds of
-- keys. The AppRole login of the Vault-compatible API makes them
-- from API keys. Each row has one key: an API key (api_key_id) or a
-- signing key (signing_key_id). A token operates as the user of its
-- key (the user_id of the key). It has the permissions of that user
-- until `expires_at`. A client can extend its life until
-- `max_expires_at`.
--
-- The delete of the row revokes the token. The cascades from its
-- key and from its user do the same. Cicada stores only the sha256
-- hash of the token string.
CREATE TABLE api_tokens (
  id              UUID PRIMARY KEY,
  api_key_id      UUID REFERENCES api_keys(id) ON DELETE CASCADE,
  signing_key_id  UUID REFERENCES signing_keys(id) ON DELETE CASCADE,
  name            TEXT NOT NULL DEFAULT '',
  token_hash      TEXT NOT NULL UNIQUE,
  expires_at      TIMESTAMPTZ NOT NULL,
  max_expires_at  TIMESTAMPTZ NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  CONSTRAINT api_tokens_one_key
    CHECK ((api_key_id IS NULL) <> (signing_key_id IS NULL))
);

CREATE INDEX api_tokens_api_key ON api_tokens(api_key_id)
  WHERE api_key_id IS NOT NULL;
CREATE INDEX api_tokens_signing_key ON api_tokens(signing_key_id)
  WHERE signing_key_id IS NOT NULL;
-- This index is for the delete of the expired rows, which occurs
-- when Cicada makes a new token.
CREATE INDEX api_tokens_expires ON api_tokens(expires_at);

CREATE TABLE devices (
  id          UUID PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  enabled     BOOLEAN NOT NULL DEFAULT FALSE,
  groups      TEXT[] NOT NULL DEFAULT '{}',
  -- The last time that Cicada received data from the device. With a
  -- websocket, that is the time of its last frame. Cicada writes it
  -- at regular intervals during the connection, at the connect, and
  -- at the disconnect. Without a websocket, that is the time of its
  -- last signed http request, and Cicada does not write it for each
  -- request. This is telemetry and not configuration (refer to the
  -- devices_updated_at trigger).
  last_seen_at TIMESTAMPTZ,
  -- This whitelist is applicable to each request of the device.
  cidr_whitelist TEXT[] NOT NULL DEFAULT '{}',
  -- The time, in seconds, during which each public key of the
  -- device can authenticate after its created_at. With 0, a key has
  -- no expiry time. The write API accepts 0, or a value of one hour
  -- or more.
  key_max_age_secs BIGINT NOT NULL DEFAULT 0
    CONSTRAINT devices_key_max_age_nonneg CHECK (key_max_age_secs >= 0),
  -- The time of the last change of key_max_age_secs. The life of a
  -- key starts at its created_at or at this time, and the newer of
  -- the two times is applicable. A change does not cause a key to
  -- become expired immediately, and it gives an expired key a new
  -- life.
  key_max_age_set_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  -- For ephemeral devices. Cicada deletes the device after it
  -- receives no data from the device for this number of seconds: no
  -- websocket frame and no signed request. The time starts at the
  -- newest of three times. The first is the last time that Cicada
  -- received data from the device (last_seen_at, or created_at if
  -- last_seen_at is NULL). The second is the created_at of the
  -- newest key of the device. The third is the start of Cicada.
  --
  -- Cicada does not delete a disabled device. Cicada also does not
  -- delete a device that has no key (refer to device_public_keys).
  -- The time of such a device starts when it gets its first key.
  -- With 0, Cicada does not delete the device. The write API
  -- accepts 0, or a value of ten minutes or more. That is more
  -- than the longest reconnect interval of a device that operates
  -- correctly.
  delete_after_disconnect_secs BIGINT NOT NULL DEFAULT 0
    CONSTRAINT devices_delete_after_disconnect_nonneg
      CHECK (delete_after_disconnect_secs >= 0),
  -- A config column. It has no setting at this time.
  config      JSONB NOT NULL DEFAULT '{}'
    CONSTRAINT devices_config_object
    CHECK (jsonb_typeof(config) = 'object'),
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX devices_name_trgm
  ON devices USING GIN (name gin_trgm_ops);

-- The public keys that a device authenticates with. A request that
-- one of these keys signs is a request of the device. A key is for
-- only one device (the primary key). The auth lookup uses this. The
-- websocket registry also uses it, because it has one connection
-- for each device.
--
-- A device has more than one key only temporarily. Periphery
-- rotates its key pair in three steps:
--
-- * It adds the new public key in a request that the previous key
--   signs.
-- * It changes to the new key.
-- * It removes the previous key in a request that the new key
--   signs.
--
-- An admin can also add a replacement key before the device uses
-- it.
--
-- A device can have no key. A user can make a device without a
-- key. A recovery key then gives the device its first key (refer
-- to recovery_keys). After a device has a key, the write API makes
-- sure that the device keeps a minimum of one key.
--
-- A query reads a device row together with its keys, as a
-- `public_keys` JSON column (db/query/device.rs).
CREATE TABLE device_public_keys (
  public_key  TEXT PRIMARY KEY,
  device_id   UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  -- The fingerprint of the ML-DSA-65 key of the public key, or NULL
  -- (refer to signing_keys). A write that names a key of the device
  -- without a fingerprint keeps the fingerprint of the key.
  post_quantum TEXT,
  created_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX device_public_keys_device_id
  ON device_public_keys (device_id);

CREATE TABLE onboarding_keys (
  id          UUID PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  -- There are two kinds of onboarding key (refer to
  -- onboarding_keys_credential).
  --
  -- The first kind is a key pair. The device signs its onboarding
  -- request with the private key, and Cicada finds the onboarding
  -- key by this public key.
  public_key  TEXT UNIQUE,
  -- The fingerprint of the ML-DSA-65 key of the public key, or NULL
  -- (refer to signing_keys). A key that Cicada makes, or that it
  -- gets from its private key, has the fingerprint from the start.
  -- A key for a trusted issuer rule has no fingerprint.
  post_quantum TEXT,
  -- The second kind is a key for a trusted issuer rule. The device
  -- sends no signature, but a token from its platform, for example
  -- a service account token of Kubernetes. Cicada uses the trusted
  -- issuer in `issuer_id` to make sure that the token is correct
  -- (trusted_issuers.issuer_id). Then the token must agree with the
  -- rule `rule_id` of that issuer. The device onboards with the key
  -- of that rule.
  --
  -- Because a rule has a maximum of one key (refer to
  -- onboarding_keys_issuer_rule_key), the rule identifies only one
  -- key.
  issuer_id   TEXT,
  rule_id     TEXT,
  CONSTRAINT onboarding_keys_credential CHECK (
    (public_key IS NOT NULL AND issuer_id IS NULL AND rule_id IS NULL)
    OR (public_key IS NULL AND issuer_id IS NOT NULL
        AND rule_id IS NOT NULL)
  ),
  CONSTRAINT onboarding_keys_issuer_rule_key UNIQUE (issuer_id, rule_id),
  CONSTRAINT onboarding_keys_post_quantum
    CHECK (post_quantum IS NULL OR public_key IS NOT NULL),
  enabled     BOOLEAN NOT NULL DEFAULT TRUE,
  groups      TEXT[] NOT NULL DEFAULT '{}',
  expires_at  TIMESTAMPTZ,
  -- This whitelist is applicable to each request that uses the key.
  cidr_whitelist TEXT[] NOT NULL DEFAULT '{}',
  -- The key_max_age_secs of the devices that the key onboards.
  device_key_max_age_secs BIGINT NOT NULL DEFAULT 0
    CONSTRAINT onboarding_keys_device_key_max_age_nonneg
      CHECK (device_key_max_age_secs >= 0),
  -- The delete_after_disconnect_secs of the devices that the key
  -- onboards.
  device_delete_after_disconnect_secs BIGINT NOT NULL DEFAULT 0
    CONSTRAINT onboarding_keys_device_delete_after_disconnect_nonneg
      CHECK (device_delete_after_disconnect_secs >= 0),
  -- A config column. It has no setting at this time.
  config      JSONB NOT NULL DEFAULT '{}'
    CONSTRAINT onboarding_keys_config_object
    CHECK (jsonb_typeof(config) = 'object'),
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX onboarding_keys_name_trgm
  ON onboarding_keys USING GIN (name gin_trgm_ops);

-- Credentials that give access back to one device when the key of
-- the device cannot authenticate. A recovery key operates one time
-- only. A RecoverDevice request that a recovery key signs contains
-- a new key. In one transaction, the request replaces the public
-- keys of the device with the new key and sets consumed_at. Cicada
-- stores only the public key of the recovery key. The delete of a
-- device also deletes its recovery keys.
--
-- A recovery key also gives a device that has no key its first key
-- (refer to device_public_keys).
CREATE TABLE recovery_keys (
  id          UUID PRIMARY KEY,
  device_id   UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  public_key  TEXT NOT NULL UNIQUE,
  -- The fingerprint of the ML-DSA-65 key of the public key (refer
  -- to signing_keys). Cicada makes the key, and stores it with its
  -- fingerprint.
  post_quantum TEXT NOT NULL,
  expires_at  TIMESTAMPTZ,
  consumed_at TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

CREATE INDEX recovery_keys_device_id ON recovery_keys (device_id);

-- All the public keys that credentials sign requests with, from all
-- four tables (device_public_keys, onboarding_keys, recovery_keys,
-- signing_keys). A signed request identifies its signer only by the
-- public key. Its X-API-TYPE header selects the table, and the
-- signature does not include that header. As a result, one key must
-- not be in two credentials. If it is, an attacker who records a
-- signed request can send it again as the other credential, in the
-- timestamp tolerance.
--
-- The triggers after this table keep the table correct. The primary
-- key rejects a second credential with the same key (409 in
-- db/sql.rs). Row triggers do not operate on TRUNCATE. When you
-- truncate one of the four tables, also truncate this table.
CREATE TABLE credential_public_keys (
  public_key  TEXT PRIMARY KEY,
  kind        TEXT NOT NULL CONSTRAINT credential_public_keys_kind
    CHECK (kind IN
      ('Device', 'OnboardingKey', 'RecoveryKey', 'SigningKey'))
);

-- Adds NEW.public_key to credential_public_keys for the credential
-- kind TG_ARGV[0], and removes OLD.public_key. This is an AFTER row
-- trigger. If a different row of the same table has the key, the
-- constraint of that table rejects the write first.
CREATE FUNCTION register_credential_public_key() RETURNS trigger
LANGUAGE plpgsql AS
$$
BEGIN
  -- An onboarding key for a trusted issuer rule has no public key,
  -- and there is no key to add or remove.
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

-- The hook run log. A row is one hook run: one attempt of a change
-- hook that the device reports (ReportHookRun). The device page
-- shows the rows (ListHookRuns, for which device:read is
-- necessary). The text fields come from the device, and Periphery
-- redacts them the same as its log lines. The hook label and the
-- action contain no credentials. Cicada cuts the text fields to its
-- length limits when it records the row (db/query/hook_run.rs).
--
-- The rows do not change, and the delete of a device deletes its
-- rows. After each INSERT, Cicada keeps only the newest rows of the
-- device, to a maximum of device_log_retention_cap. The audit
-- retention task applies the same maximum. It also deletes the rows
-- from before the last device_log_retention_days days.
CREATE TABLE hook_runs (
  id            UUID PRIMARY KEY,
  device_id     UUID NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  -- The hook from the config of the device
  -- (`mounts|action=target|...`), with redacted credentials.
  hook          TEXT NOT NULL,
  -- The effect of the action, in one line, for example
  -- 'container restart app'.
  action        TEXT NOT NULL,
  -- The source of the change. Sync: a sync that wrote different
  -- bytes. Event: a change event that Cicada sent for a FUSE mount.
  -- A FUSE mount writes no bytes.
  trigger       TEXT NOT NULL
    CHECK (trigger IN ('Sync', 'Event')),
  -- The changed mounts that started the hook. `mounts` contains
  -- their names, and `mountpoints` contains their mountpoints in
  -- the same sequence. `environments` contains the environments of
  -- those mounts, each one time.
  mounts        TEXT[] NOT NULL,
  mountpoints   TEXT[] NOT NULL,
  environments  TEXT[] NOT NULL,
  -- The number of this attempt for the change. The first attempt is
  -- 1. After an attempt with an error, Periphery waits and then
  -- tries again, to a maximum of max_attempts. max_attempts is the
  -- retries of the hook plus the first attempt.
  attempt       INTEGER NOT NULL,
  max_attempts  INTEGER NOT NULL,
  duration_ms   BIGINT NOT NULL,
  -- The error of the hook run. It is NULL if there was no error.
  -- The `failed` filter of ListHookRuns uses this column.
  error         TEXT,
  -- The output of the action: the output of an exec, the status and
  -- the start of the body of an http response, or the containers
  -- that the action changed. It is NULL if the action gave no
  -- output.
  output        TEXT,
  created_at    TIMESTAMPTZ NOT NULL,
  updated_at    TIMESTAMPTZ NOT NULL
);

-- This index is for the list on the device page (the hook runs of
-- one device, newest first). It is also for the delete of the rows
-- above the maximum of a device.
CREATE INDEX hook_runs_device
  ON hook_runs (device_id, created_at DESC);
-- This index is for the delete by device_log_retention_days. That
-- delete reads the rows in ascending created_at sequence, the same
-- as for logs_created_at.
CREATE INDEX hook_runs_created_at ON hook_runs (created_at);

-- Filesystems. A filesystem can have a source on a provider (a git
-- host or a different Cicada). A sync fills such a filesystem with
-- a copy of the source. The source columns identify its repository,
-- with a ref and a subfolder, or its remote filesystem. Because
-- these columns are on the filesystem and not on the provider, one
-- credential is sufficient for many filesystems.
--
-- Cicada writes the source tree into usual node rows. The rows are
-- encrypted, and interpolation is applicable to them. The devices
-- and all the other subsystems see usual nodes.
--
-- The source is the authority for the contents. Cicada rejects node
-- writes on a filesystem with a source. When the source deletes a
-- file, Cicada archives the node. Cicada writes no checkpoints,
-- because the source is the history.
CREATE TABLE filesystems (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  -- The encryption key of the filesystem. It encrypts all the files
  -- in the filesystem. When Cicada makes the filesystem, it sets
  -- the default key here. The column is NULL only if there was no
  -- encryption key at that time. Then the first file write sets the
  -- default key of that time.
  --
  -- A change of the key rotates all the nodes to the new key. If
  -- the key of a node is different after that, the rotation is not
  -- completed. The derived unrotated_nodes count shows the number
  -- of such nodes.
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  checkpointing   TEXT NOT NULL DEFAULT 'Enabled'
    CHECK (checkpointing IN ('Enabled', 'Disabled')),
  -- The number of unnamed checkpoints that each file keeps, if the
  -- file and its folders have no value (refer to
  -- nodes.checkpoint_retention). If this column is NULL, the file
  -- uses the default_checkpoint_retention setting of Cicada.
  checkpoint_retention  INTEGER
    CONSTRAINT filesystems_checkpoint_retention_range
    CHECK (checkpoint_retention BETWEEN 0 AND 100000),
  interpolation   TEXT NOT NULL DEFAULT 'Brackets'
    CHECK (interpolation IN ('Brackets', 'CurlyBrackets', 'EnvVar', 'Disabled')),
  -- The source. A filesystem with a provider has a source.
  -- `provider` and `repo` are set together (refer to
  -- filesystems_source_pair). The API cannot write the sync status
  -- columns.
  provider        UUID REFERENCES providers(id) ON DELETE RESTRICT,
  -- Git: the repository path on the provider. The endpoint of the
  -- provider and this path together make the clone URL, for example
  -- 'org/configs' on 'https://github.com'. Cicada: the id (fs_..)
  -- or the name of the remote filesystem.
  repo            TEXT,
  -- Git: the branch or the tag that the filesystem syncs from. NULL
  -- is the remote HEAD. The column is always NULL for Cicada
  -- sources.
  git_ref         TEXT,
  -- The subfolder of the source that this filesystem copies. It can
  -- also be one file. Then that file is the only file at the root
  -- of the filesystem. An empty value is the root of the source.
  subpath         TEXT NOT NULL DEFAULT '',
  -- Cicada sources only: the remote environments that the remote
  -- Cicada renders the files with. The values are ids or paths, in
  -- sequence, and a subsequent environment overrides a previous
  -- one. If the column is empty, the files sync as the stored
  -- templates, and this Cicada interpolates them.
  --
  -- Because a CHECK cannot read the kind of the provider in
  -- `providers`, the write API makes sure that only Cicada sources
  -- set the column. This CHECK rejects the column on local
  -- filesystems and on sources with a ref. It also makes sure that
  -- each statement that clears a source clears the column.
  source_environments TEXT[] NOT NULL DEFAULT '{}',
  CONSTRAINT filesystems_source_environments CHECK (
    cardinality(source_environments) = 0
    OR (provider IS NOT NULL AND git_ref IS NULL)
  ),
  -- The stamp of the last sync that had no error. The sync uses it
  -- to find changes. Git: the commit. Cicada: a sync stamp that
  -- contains the tree digest, the remote filesystem id, and, for
  -- rendered sources, the fingerprint of the remote environments.
  -- Cicada only compares the stamp and does not read its parts.
  synced_commit   TEXT,
  last_sync       TIMESTAMPTZ,
  last_error      TEXT,
  CONSTRAINT filesystems_source_pair CHECK (
    (provider IS NULL AND repo IS NULL)
    OR (provider IS NOT NULL AND repo IS NOT NULL AND repo <> '')
  ),
  archived        TIMESTAMPTZ,
  -- A config column. It has no setting at this time.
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

-- This index is for the filesystem list of a provider and for the
-- source list of the sync. It is also for the release of the
-- sources on a purge.
CREATE INDEX filesystems_provider ON filesystems(provider)
  WHERE provider IS NOT NULL;

CREATE TABLE nodes (
  id              UUID PRIMARY KEY,
  filesystem      UUID NOT NULL REFERENCES filesystems(id) ON DELETE CASCADE,
  inode           BIGINT NOT NULL,
  -- The inode number of the parent. It is not a node id. The root
  -- has inode 1 and no row. The first inode that Cicada gives is 2.
  parent          BIGINT NOT NULL DEFAULT 1,
  name            TEXT NOT NULL,
  -- The unix mode that a device sets on the file: the permission
  -- bits with setuid, setgid, and sticky. The maximum is 0o7777
  -- (4095), which is also the maximum that the write API accepts.
  -- The database rejects a value out of range. The alternative is
  -- to wrap or mask the value at each read.
  perm            INTEGER
    CONSTRAINT nodes_perm_range CHECK (perm BETWEEN 0 AND 4095),
  kind            TEXT NOT NULL DEFAULT 'Folder'
    CHECK (kind IN ('Folder', 'File')),
  checkpointing   TEXT NOT NULL DEFAULT 'Inherit'
    CHECK (checkpointing IN ('Inherit', 'Enabled', 'Disabled')),
  -- The retention: the number of unnamed checkpoints that the file
  -- keeps (N). When Cicada writes a checkpoint of a file, it keeps
  -- the newest N unnamed checkpoints of the file and removes the
  -- other unnamed checkpoints, in the same transaction
  -- (query::checkpoint). It removes them in the same way as
  -- DeleteCheckpoint, and the version numbers of the other
  -- checkpoints do not change.
  --
  -- * NULL: the file uses the value of the nearest folder above it.
  --   If no folder has a value, it uses the value of the
  --   filesystem. If the filesystem has no value, it uses the
  --   default_checkpoint_retention setting of Cicada.
  -- * 0: the file keeps all its checkpoints.
  --
  -- A checkpoint with a name does not count, and Cicada does not
  -- remove it. Cicada does not remove the newest checkpoint of a
  -- file. The value of a folder is applicable to the files below
  -- it. A lower value removes checkpoints only at the next
  -- checkpoint of each file. secrets.checkpoint_retention is the
  -- same for a secret.
  checkpoint_retention  INTEGER
    CONSTRAINT nodes_checkpoint_retention_range
    CHECK (checkpoint_retention BETWEEN 0 AND 100000),
  interpolation   TEXT NOT NULL DEFAULT 'Inherit'
    CHECK (interpolation IN ('Inherit', 'Brackets', 'CurlyBrackets', 'EnvVar', 'Disabled')),
  -- The key that wraps the data key of the node. It is the key of
  -- the filesystem, but during a key rotation it can be the
  -- previous key. Each node has the column. This lets Cicada
  -- complete a rotation that stopped: each node that the rotation
  -- did not move continues to identify the key that decrypts it.
  -- The API cannot set the column directly.
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  data_key         TEXT,
  data_key_nonce   TEXT,
  -- The ciphertext of the file, as bytes. The text form of a
  -- ciphertext is a cipher marker and base64url, and it is
  -- approximately 33 percent larger. This column contains the bytes
  -- without the marker, because the length of data_data_nonce
  -- identifies the cipher (refer to nonce_cipher). Cicada adds the
  -- marker again when it reads the column (db::payload). The
  -- data_data columns of secrets and checkpoints are the same.
  data_data        BYTEA,
  data_data_nonce  TEXT,
  -- The marker of the source version for the data of a synced node.
  -- The sync writes it. A diff compares the markers and does not
  -- decrypt the file contents. The column is NULL for nodes that
  -- are not synced.
  --
  -- Git blob ids and the markers of rendered Cicada sources
  -- identify the contents: equal markers show equal contents. The
  -- other Cicada markers identify one version of a remote node, by
  -- its node id and its update stamp. Then equal markers show that
  -- no remote write changed the stamp between the two syncs.
  synced_oid      TEXT,
  -- The length of the plaintext data, in bytes. It is 0 for folders
  -- and for files without data. Because each data write sets it,
  -- the lists and the attribute reads know the size of a file and
  -- do not decrypt it. A key rotation rewraps the envelope and does
  -- not change the plaintext or this column.
  size            BIGINT NOT NULL DEFAULT 0,
  -- The archive of a folder sets this column on its full subtree.
  archived        TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  UNIQUE (filesystem, inode),
  CONSTRAINT nodes_data_envelope CHECK (
    (data_key IS NULL) = (data_data IS NULL)
    AND (data_key IS NULL) = (data_key_nonce IS NULL)
    AND (data_key IS NULL) = (data_data_nonce IS NULL)
  ),
  -- A data envelope always identifies the key that decrypts it, and
  -- a node has a key only if it has an envelope. Only files have
  -- data.
  CONSTRAINT nodes_data_keyed CHECK (
    (encryption_key IS NULL) = (data_key IS NULL)
  ),
  CONSTRAINT nodes_data_on_files CHECK (data_key IS NULL OR kind = 'File')
);

CREATE INDEX nodes_fs_parent ON nodes(filesystem, parent);

-- The names of siblings are unique only for active nodes. The
-- inodes are unique for active nodes and archived nodes, and a
-- restore gives no new inodes.
CREATE UNIQUE INDEX nodes_fs_parent_name_active
  ON nodes(filesystem, parent, name) WHERE archived IS NULL;

CREATE INDEX nodes_name_trgm
  ON nodes USING GIN (name gin_trgm_ops);

CREATE INDEX nodes_encryption_key
  ON nodes(encryption_key)
  WHERE encryption_key IS NOT NULL;

-- This index is for the `unrotated_nodes` count of each filesystem,
-- and for the rotation list of a filesystem. The count is the
-- number of nodes that have data with a key that is not the key of
-- the filesystem. The two queries are index-only. Without the
-- index, a heap read is necessary for each node of each filesystem
-- in a list. The count reads the two ranges below and above the key
-- of the filesystem. These ranges contain only the nodes that are
-- not rotated (db/query/filesystem.rs).
--
-- The predicate uses the key column and not the envelope. Because
-- of nodes_data_keyed, it selects the same rows. data_data changes
-- on each content write. With a predicate on data_data, each of
-- those writes becomes a non-HOT update that changes all the
-- indexes of the table.
CREATE INDEX nodes_fs_key
  ON nodes(filesystem, encryption_key)
  WHERE encryption_key IS NOT NULL;

-- This index is for the list of archived nodes. The list sorts by
-- archive time, newest first, and reads the index from the end.
-- Because the index is ascending, each archive adds to the
-- rightmost leaf. That leaf splits by fillfactor and not 50/50, the
-- same as for logs_created_at.
CREATE INDEX nodes_archived
  ON nodes(archived)
  WHERE archived IS NOT NULL;

-- This index is for the file count of the dashboard
-- (GetCounts.files). The count is the active files of each
-- filesystem, for the full instance or for the filesystems that the
-- client has access to. `nodes` is the largest table on an instance
-- with much data. Without this index, each load of the home page
-- reads the full tree of each filesystem, and then discards the
-- folders and the archived subtrees.
CREATE INDEX nodes_active_files
  ON nodes (filesystem)
  WHERE archived IS NULL AND kind = 'File';

-- The inode counters: one row for each filesystem. Each new node
-- gets its inode from one UPSERT. The UPSERT is atomic, and two
-- requests cannot get the same MAX(inode). Cicada does not use the
-- inode of a purged node again.
CREATE TABLE inode_counters (
  filesystem  UUID PRIMARY KEY
    REFERENCES filesystems(id) ON DELETE CASCADE,
  -- The last inode that Cicada gave to a node.
  last_inode  BIGINT NOT NULL
);

-- Environments. An environment contains secrets, the same as a
-- filesystem contains nodes. An environment has the encryption key
-- for its secrets. Through its secret mappings (refer to
-- secret_mappings), it also has external sources for the names that
-- it cannot resolve locally.
--
-- A read puts the environments of the request into one secret map,
-- in sequence. A subsequent environment overrides a previous one.
-- In one environment, the local secrets resolve a name first. Then
-- its mappings resolve the name in the sequence of their positions,
-- and the first mapping that has the name supplies the value.
--
-- The environments make a tree. A child inherits from its
-- ancestors: a read of `app/prod` applies `app` first and then
-- `app/prod`. All the interfaces identify a child by its path.
-- Access goes up the tree and not down. A policy that gives
-- `app/prod` also reads the secrets that `app/prod` inherits. A
-- policy that gives `app` does not give `app/prod`.
CREATE TABLE environments (
  id              UUID PRIMARY KEY,
  -- The name of the environment without the names of its ancestors.
  -- Through `path`, it is unique for the active siblings. The API
  -- validates it as one path component (names.rs). It must not be
  -- empty, `.`, or `..`. It must not contain `/`, NUL, or the
  -- separators of the environment list grammar and the spec
  -- grammar.
  name            TEXT NOT NULL,
  -- The parent environment. It is NULL for a root. The purge of a
  -- parent is only possible after the purge of its children.
  -- RESTRICT prevents it, and the API rejects the delete request
  -- before that. An active environment has only active ancestors.
  -- The archive rejects an environment with active children, and
  -- the restore rejects an environment with an archived parent.
  parent          UUID REFERENCES environments(id) ON DELETE RESTRICT,
  -- The names from the root to this environment, with `/` between
  -- them (`app/prod`). The path of a root is its name. Cicada
  -- stores the path and does not calculate it at each read. A
  -- rename, a move to a different parent, or a restore writes it
  -- again for the full subtree in the same transaction. Because
  -- this includes archived rows, the paths are correct after a
  -- restore. Interpolation requests, mounts, the Vault-compatible
  -- API, and the Terraform provider identify environments by path.
  path            TEXT NOT NULL,
  description     TEXT NOT NULL DEFAULT '',
  -- The number of unnamed checkpoints that each secret of the
  -- environment keeps, if the secret has no value (refer to
  -- secrets.checkpoint_retention). If this column is NULL, the
  -- secret uses the default_checkpoint_retention setting of Cicada.
  -- A child environment does not use the value of its parent.
  checkpoint_retention  INTEGER
    CONSTRAINT environments_checkpoint_retention_range
    CHECK (checkpoint_retention BETWEEN 0 AND 100000),
  -- The encryption key of the environment. It encrypts all the
  -- secrets in the environment. It operates the same as
  -- filesystems.encryption_key does for files. The derived count
  -- for a rotation that is not completed is unrotated_secrets.
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  -- An archived environment does not resolve names. Interpolation
  -- and the Vault API ignore it. Its secrets stay for a restore.
  archived        TIMESTAMPTZ,
  -- A config column. It has no setting at this time.
  config          JSONB NOT NULL DEFAULT '{}'
    CONSTRAINT environments_config_object
    CHECK (jsonb_typeof(config) = 'object'),
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  CONSTRAINT environments_not_own_parent
    CHECK (parent IS NULL OR parent <> id)
);

-- A path is unique only for active environments. Because a path
-- contains the path of the parent, this makes a name unique for its
-- siblings.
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
  -- The environment that contains the secret. The same name can be
  -- in more than one environment.
  environment     UUID NOT NULL
    REFERENCES environments(id) ON DELETE CASCADE,
  description     TEXT NOT NULL DEFAULT '',
  -- The number of unnamed checkpoints that the secret keeps. It
  -- operates the same as nodes.checkpoint_retention. If it is NULL,
  -- the secret uses the value of its environment. If the
  -- environment has no value, the secret uses the
  -- default_checkpoint_retention setting of Cicada.
  checkpoint_retention  INTEGER
    CONSTRAINT secrets_checkpoint_retention_range
    CHECK (checkpoint_retention BETWEEN 0 AND 100000),
  -- The key that wraps the data key of the secret. It is the key of
  -- the environment, but during a key rotation it can be the
  -- previous key (refer to nodes.encryption_key).
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  data_key         TEXT,
  data_key_nonce   TEXT,
  -- The ciphertext as bytes (refer to nodes.data_data).
  data_data        BYTEA,
  data_data_nonce  TEXT,
  archived        TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  CONSTRAINT secrets_data_envelope CHECK (
    (data_key IS NULL) = (data_data IS NULL)
    AND (data_key IS NULL) = (data_key_nonce IS NULL)
    AND (data_key IS NULL) = (data_data_nonce IS NULL)
  ),
  -- The same as nodes_data_keyed.
  CONSTRAINT secrets_data_keyed CHECK (
    (encryption_key IS NULL) = (data_key IS NULL)
  )
);

-- This index is for the lists of an environment, for the cascade
-- from an environment, and for the lookups by name that include
-- archived secrets. Those lookups are the Vault reads of a version,
-- the metadata reads, undelete, and destroy. The partial unique
-- index secrets_name_environment_active does not include archived
-- secrets.
CREATE INDEX secrets_environment_name ON secrets(environment, name);

CREATE UNIQUE INDEX secrets_name_environment_active
  ON secrets(name, environment) WHERE archived IS NULL;

CREATE INDEX secrets_name_trgm
  ON secrets USING GIN (name gin_trgm_ops);

CREATE INDEX secrets_encryption_key
  ON secrets(encryption_key)
  WHERE encryption_key IS NOT NULL;

-- This index is for the `unrotated_secrets` count of each
-- environment and for the rotation list of an environment. It is
-- the same as nodes_fs_key.
CREATE INDEX secrets_env_key
  ON secrets(environment, encryption_key)
  WHERE encryption_key IS NOT NULL;

-- This index is for the list of archived secrets. It is the same as
-- nodes_archived.
CREATE INDEX secrets_archived
  ON secrets(archived)
  WHERE archived IS NOT NULL;

CREATE TABLE checkpoints (
  id              UUID PRIMARY KEY,
  -- The target. Only one of node_id and secret_id is set.
  node_id         UUID REFERENCES nodes(id) ON DELETE CASCADE,
  secret_id       UUID REFERENCES secrets(id) ON DELETE CASCADE,
  name            TEXT NOT NULL DEFAULT '',
  description     TEXT NOT NULL DEFAULT '',
  -- The version number in the chain of the target, which only
  -- increases. The assign_checkpoint_version trigger sets it. The
  -- chain of a secret is the history of its values, because each
  -- new secret and each value update writes a checkpoint. This
  -- gives each secret versions as in KV v2, and the
  -- Vault-compatible API supplies them (`/vault/v1`). The chain of
  -- a node contains only the writes that its checkpointing mode
  -- kept, or that the `checkpoint` override of a request kept.
  -- Filesystems with a source write no checkpoints. The retention
  -- removes unnamed checkpoints from a chain (refer to
  -- nodes.checkpoint_retention).
  version         INTEGER NOT NULL,
  -- The data envelope of the checkpoint, with the checkpoint id as
  -- associated data, and the key that wraps its data key. The two
  -- are NULL on the tombstone of a destroyed version.
  encryption_key  UUID REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  data_key         TEXT,
  data_key_nonce   TEXT,
  -- The ciphertext as bytes (refer to nodes.data_data).
  data_data        BYTEA,
  data_data_nonce  TEXT,
  -- Set when the Vault-compatible API destroys the version
  -- (`destroy/`). The row stays as a tombstone. The version keeps
  -- its number, and the KV metadata of the secret shows it as
  -- destroyed, the same as on Vault. Cicada removes its data
  -- permanently. After that, the row does not refer to an
  -- encryption key and does not prevent the purge of that key.
  --
  -- Tombstones are only for the Vault version reads and the Vault
  -- metadata. The native checkpoint reads, lists, updates, and
  -- deletes do not include them. The purge of the target removes
  -- them with the other checkpoints of its chain. The newest
  -- checkpoint of a target is not a tombstone, because destroy
  -- rejects the newest version.
  destroyed_at    TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL,
  CONSTRAINT checkpoints_one_target
    CHECK ((node_id IS NULL) <> (secret_id IS NULL)),
  -- A checkpoint that is not a tombstone has its full envelope and
  -- its key. A tombstone has no envelope and no key.
  CONSTRAINT checkpoints_destroyed_no_data CHECK (
    CASE WHEN destroyed_at IS NULL
      THEN num_nulls(encryption_key, data_key, data_key_nonce,
        data_data, data_data_nonce) = 0
      ELSE num_nonnulls(encryption_key, data_key, data_key_nonce,
        data_data, data_data_nonce) = 0
    END
  )
);

-- The target indexes: the checkpoint chain of each secret and of
-- each node, by version. Each read of the chain of one target uses
-- them.
--
-- A version is unique in a chain, and it does not change. The
-- delete of a checkpoint must not change the numbers of the
-- subsequent checkpoints, because Vault clients cache version
-- numbers. To prevent such a change, the assign_checkpoint_version
-- trigger only counts up from the MAX at that time, and the MAX
-- includes tombstones. The native deletes and the Vault destroy
-- reject the newest checkpoint of a target, and the retention does
-- not remove it. As a result, the MAX does not decrease. Only the
-- purge of the target removes it.
--
-- The trigger gives the numbers of a chain in the sequence in which
-- Cicada writes the checkpoints, and the version sequence is the
-- creation sequence. list_checkpoints sorts its default (newest
-- first) by version, and a created_at index is not necessary.
--
-- The indexes are partial because a row has one target. Without the
-- predicate, the other index gets a NULL entry for each row. This
-- table increases with each data write.
CREATE UNIQUE INDEX checkpoints_secret_version
  ON checkpoints(secret_id, version) WHERE secret_id IS NOT NULL;
CREATE UNIQUE INDEX checkpoints_node_version
  ON checkpoints(node_id, version) WHERE node_id IS NOT NULL;

-- There is no trigram index on `name`. ListCheckpoints shows the
-- checkpoints of one target. The target index selects them before
-- the `terms` filter. No request does a search of checkpoint names
-- across targets.

CREATE INDEX checkpoints_encryption_key
  ON checkpoints(encryption_key);

-- Sets the next version on an INSERT, unless the INSERT sets a
-- version. First, it locks the row of the target. With the lock,
-- the checkpoint INSERTs of one target occur one after the other,
-- and two INSERTs cannot get the same MAX(version) + 1.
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

-- Roles. A role is a set of capabilities with a name. Policies give
-- roles on their scopes.
--
-- The built-in roles are also rows (`builtin`). A policy gives a
-- built-in role by its name, and a custom role cannot use that
-- name. While `auto_update` is TRUE, Cicada writes the capabilities
-- of each built-in role at startup. A change of a built-in role
-- clears the flag until a reset of the role.
--
-- A policy gives a custom role by its id. A custom role contains
-- only capabilities and no other roles.
CREATE TABLE roles (
  id            UUID PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE,
  description   TEXT NOT NULL DEFAULT '',
  -- The capabilities by their `area:verb` names, in the sequence of
  -- the catalog. A built-in role contains all the capabilities of
  -- the roles that it includes.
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
  -- The groups that the policy is applicable to. With '{*}', it is
  -- applicable to all users and all devices.
  groups            TEXT[] NOT NULL DEFAULT '{}',
  -- The capabilities that the policy gives directly, by their
  -- `area:verb` names. The capabilities of its roles are not in
  -- this column. Each capability is applicable to the scope for its
  -- resource kind (refer to the columns and the tables that
  -- follow).
  capabilities      TEXT[] NOT NULL DEFAULT '{}',
  -- TRUE if the policy is applicable to all filesystems: those of
  -- this time and those that Cicada makes subsequently. Then
  -- policy_filesystems has no rows for the policy. In the API, this
  -- is `filesystems = ["*"]`.
  all_filesystems   BOOLEAN NOT NULL DEFAULT FALSE,
  -- The same for environments and policy_environments.
  all_environments  BOOLEAN NOT NULL DEFAULT FALSE,
  -- The same for encryption keys and policy_encryption_keys.
  all_encryption_keys BOOLEAN NOT NULL DEFAULT FALSE,
  -- The same for providers and policy_providers.
  all_providers     BOOLEAN NOT NULL DEFAULT FALSE,
  -- The groups in which the device capabilities, the onboarding key
  -- capabilities, and the user capabilities are applicable. They
  -- are applicable to a principal if all the groups of the
  -- principal are in these groups (refer to within_groups). '{*}'
  -- is all groups.
  managed_groups    TEXT[] NOT NULL DEFAULT '{}',
  created_at        TIMESTAMPTZ NOT NULL,
  updated_at        TIMESTAMPTZ NOT NULL
);

CREATE INDEX policies_name_trgm
  ON policies USING GIN (name gin_trgm_ops);
-- This index is for the group overlap (`groups && $1`) in the
-- filters of the policy lists. The permission query of each request
-- cannot use it. That query has a CASE around the overlap, for the
-- policies that are applicable to all groups. With the CASE, the
-- planner cannot use the index. On a table this small, the planner
-- uses a sequential scan.
CREATE INDEX policies_groups
  ON policies USING GIN (groups);

CREATE TABLE policy_filesystems (
  policy_id       UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  filesystem_id   UUID NOT NULL REFERENCES filesystems(id) ON DELETE CASCADE,
  -- A path entry (`<id>/<path>`): the path in the filesystem that
  -- the row includes. An empty path is the full filesystem. The row
  -- contains the path as text, and a node at that path is not
  -- necessary. If a node gets a new name or moves to a different
  -- path, the row stays with the path. A node that moves to the
  -- path is then in the scope.
  path            TEXT NOT NULL DEFAULT '',
  -- With a path: the `<id>/<path>/*` entry. It includes all the
  -- nodes below the folder at the path: those of this time, those
  -- that Cicada makes subsequently, and archived nodes. It does not
  -- include the folder. A policy can have the two rows of one path.
  descendants     BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (policy_id, filesystem_id, path, descendants)
);

-- This index is for the cascade from the delete of a filesystem,
-- which finds the rows by filesystem. The primary key is only for
-- the lookups by policy.
CREATE INDEX policy_filesystems_filesystem
  ON policy_filesystems (filesystem_id);

-- The environments that the environment capabilities of a policy
-- are applicable to. A row includes the environment and the secrets
-- that it inherits from its ancestors. A `descendants` row (the
-- `<id>/*` entry) is different. It includes all the environments
-- below that environment: at all depths, those of this time, those
-- that Cicada makes subsequently, and archived environments. It
-- does not include the environment. A policy can have the two rows
-- of one environment.
--
-- The rows refer to the environment by id. After a rename or a move
-- of an environment, all its policies continue to give it. A
-- `descendants` row also continues to refer to the same
-- environment.
CREATE TABLE policy_environments (
  policy_id       UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  environment_id  UUID NOT NULL REFERENCES environments(id) ON DELETE CASCADE,
  descendants     BOOLEAN NOT NULL DEFAULT FALSE,
  PRIMARY KEY (policy_id, environment_id, descendants)
);

-- This index is for the cascade from the delete of an environment.
CREATE INDEX policy_environments_environment
  ON policy_environments (environment_id);

-- The encryption keys that the key capabilities of a policy are
-- applicable to. One of these capabilities is
-- `encryption_key:wrap`, for the WrapKey request and the UnwrapKey
-- request. It is applicable only while the key has is_kms. The same
-- as in the other policy tables, a row stays when its key is
-- archived, and the purge of the key deletes it.
CREATE TABLE policy_encryption_keys (
  policy_id          UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  encryption_key_id  UUID NOT NULL REFERENCES encryption_keys(id) ON DELETE CASCADE,
  PRIMARY KEY (policy_id, encryption_key_id)
);

-- This index is for the cascade from the delete of an encryption
-- key.
CREATE INDEX policy_encryption_keys_encryption_key
  ON policy_encryption_keys (encryption_key_id);

-- The providers that the provider capabilities of a policy are
-- applicable to.
CREATE TABLE policy_providers (
  policy_id    UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  provider_id  UUID NOT NULL REFERENCES providers(id) ON DELETE CASCADE,
  PRIMARY KEY (policy_id, provider_id)
);

-- This index is for the cascade from the delete of a provider.
CREATE INDEX policy_providers_provider
  ON policy_providers (provider_id);

-- The roles that a policy gives. `position` keeps the sequence of
-- the roles in the write request, and a read of the policy shows
-- that sequence. Cicada replaces a role with its capabilities when
-- it calculates the permissions. A change of a role immediately has
-- an effect on all the policies that give it. The delete of a role
-- is not possible while a policy gives it.
CREATE TABLE policy_roles (
  policy_id  UUID NOT NULL REFERENCES policies(id) ON DELETE CASCADE,
  role_id    UUID NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
  position   INT NOT NULL,
  PRIMARY KEY (policy_id, role_id)
);

-- This index is for the lookups by role: the in-use check of a role
-- and the subset check when a role changes.
CREATE INDEX policy_roles_role ON policy_roles (role_id);

-- Secret mappings. A mapping tells how one environment resolves
-- names through a provider. It contains the remote location: the
-- mode, the path, and the field. An environment can have more than
-- one mapping. If no local secret resolves a name, the mappings try
-- to resolve it in the sequence of their positions. The first
-- mapping that has the name supplies the value.
--
-- Mappings are configuration, and a delete request removes a
-- mapping immediately, without an archive, the same as for
-- policies. The purge of its provider or of its environment also
-- deletes a mapping.
CREATE TABLE secret_mappings (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  environment_id  UUID NOT NULL
    REFERENCES environments(id) ON DELETE CASCADE,
  provider_id     UUID NOT NULL
    REFERENCES providers(id) ON DELETE CASCADE,
  -- The position of the mapping in the fallback chain of the
  -- environment, in ascending sequence. For equal positions,
  -- created_at gives the sequence.
  position        BIGINT NOT NULL DEFAULT 0
    CONSTRAINT secret_mappings_position_nonneg
    CHECK (position >= 0),
  -- The relation between the names and the remote secrets. Map: one
  -- remote secret contains all the names as a map. Path: there is
  -- one remote secret for each name, below `path`.
  mode            TEXT NOT NULL DEFAULT 'Map'
    CHECK (mode IN ('Map', 'Path')),
  -- Vault: the KV v2 location 'mount/sub/path'. Barbican: the name
  -- of the secret that contains the map (Map mode), or the prefix
  -- of each name (Path mode). Cicada (Map mode only): the id or the
  -- path of the remote environment.
  path            TEXT NOT NULL DEFAULT '',
  -- Path mode, Vault only: the key in each KV secret that contains
  -- the value.
  field           TEXT,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL
);

-- The name of a mapping is unique in its environment, the same as
-- the name of a secret. The index is also for the lookups by
-- environment.
CREATE UNIQUE INDEX secret_mappings_environment_name
  ON secret_mappings(environment_id, name);
CREATE INDEX secret_mappings_provider
  ON secret_mappings(provider_id);
CREATE INDEX secret_mappings_name_trgm
  ON secret_mappings USING GIN (name gin_trgm_ops);

-- The Mogh supporter key (mogh_supporter). An admin sets it through
-- the supporter API, and it is not a config setting. The table
-- contains one row. Because the key includes the private key of the
-- instance, it is an app secret: the app key encrypts its envelope,
-- the same as for the TOTP secrets of the users. When the app key
-- changes, the supporter key moves with the TOTP secrets.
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

-- The branding for the supporter key of an organization. It
-- contains:
--
-- * the icon and the size of the icon
-- * a flag that shows the icon without the name
-- * a flag that replaces the CICADA home button with the icon and
--   the name.
--
-- An admin sets it through the supporter API, and the browser of
-- each user reads it. The table contains one row. It contains no
-- secret data, and Cicada stores it without encryption. An uploaded
-- icon is in it as a data URL, with a maximum of approximately 350
-- KB. The branding stays after the removal of the key. The UI shows
-- it only after it makes sure that the key is correct.
CREATE TABLE supporter_branding (
  id          INTEGER PRIMARY KEY
    CONSTRAINT supporter_branding_singleton CHECK (id = 1),
  branding    JSONB NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL
);

-- The audit log. It has one row for each API request that writes,
-- and for each read request that shows protected contents. A row
-- records the actor (who sent the request), the time, the method,
-- and the target (the resource of the request). A request for more
-- than one resource, for example a batch delete, makes one row for
-- each resource. This lets a filter by target find all the
-- operations on a resource.
--
-- The actor and the target are snapshots and not foreign keys. The
-- audit rows stay after the delete of the resources that they refer
-- to. The delete of a user or a filesystem does not cascade to this
-- table. Cicada does not store payloads, because secret values and
-- file contents must not get into the audit log.
CREATE TABLE logs (
  id           UUID PRIMARY KEY,
  -- For a resource that has an archive, a delete request records
  -- 'Archive' if it archived the resource. It records 'Delete' if
  -- it removed the resource permanently. Cicada makes this decision
  -- when it records the row (audit.rs). The 'Login' rows are the
  -- logins that the auth server reports (auth/audit.rs).
  operation    TEXT NOT NULL CHECK (operation IN
    ('Read', 'Create', 'Update', 'Archive', 'Delete', 'Login')),
  -- The request method, for example 'CreateSecret'.
  method       TEXT NOT NULL,
  -- 'System' is for the work that Cicada does without a request,
  -- for example the sync of the workload users at startup. It is
  -- not a credential. Its rows have the nil actor_id, the
  -- actor_name 'Core', and the IP address 0.0.0.0.
  actor_type   TEXT NOT NULL
    CHECK (actor_type IN
      ('User', 'Device', 'OnboardingKey', 'RecoveryKey', 'System')),
  actor_id     UUID NOT NULL,
  -- The username or the device name at the time of the request.
  actor_name   TEXT NOT NULL,
  -- The IP address of the client that sent the request. This is the
  -- socket peer, or the forwarded client address if the peer is a
  -- trusted proxy. The source IP whitelists use the same address.
  -- The websocket requests of a device have the address that opened
  -- its connection.
  ip           INET NOT NULL,
  -- The resource of the request, if there is one. The columns
  -- contain its kind, and its id, its name, or the two. The request
  -- identifies the resource by id or by name, and that tells which
  -- of the two columns are set. The kind is an enum, the same as
  -- all the other kinds (the LogTargetKind strings).
  --
  -- The audit rows stay longer than a code version: 90 days as the
  -- default, and permanently if the retention is off. A migration
  -- that changes the name of a variant or removes a variant must
  -- also change the rows that have it. If it does not, the logs
  -- list gets an error on those rows.
  target_type  TEXT CHECK (target_type IN ('Filesystem', 'Node',
    'Secret', 'Environment', 'Provider', 'SecretMapping',
    'LoginProvider', 'TrustedIssuer', 'EncryptionKey', 'Checkpoint',
    'Policy', 'Role', 'User', 'Device', 'OnboardingKey',
    'RecoveryKey', 'ApiKey', 'ApiToken', 'SigningKey')),
  target_id    UUID,
  target_name  TEXT,
  -- A row with a node as its target contains the filesystem of the
  -- node. This lets the target filter of ListLogs (target_id OR
  -- target_filesystem) find all the node operations in a
  -- filesystem. A row with the target kind Filesystem always shows
  -- a request on the filesystem and not on one of its nodes.
  target_filesystem  UUID,
  -- The environments that a row is related to:
  --
  -- * the environment of a secret target
  -- * the environments of an interpolated file read, with the
  --   ancestors that they inherit from (root first), in the
  --   sequence in which the read applied them
  -- * the ancestors of an environment export, or of a Vault map
  --   read, that inherits. The environment is the target.
  --
  -- The first column contains the ids. An element is NULL if Cicada
  -- found no active environment for the reference when it recorded
  -- the row. The second column contains the paths at that time, in
  -- the same sequence. If Cicada found no environment, the element
  -- is the reference from the request. The second column is a
  -- snapshot, the same as target_name.
  --
  -- The two columns are NULL on a row that is related to no
  -- environment: a file read without interpolation, or a write to a
  -- resource that is not a secret. The target filter of ListLogs
  -- uses the ids, and a filter by environment finds the requests on
  -- its secrets and the reads that showed them.
  target_environments       UUID[],
  target_environment_names  TEXT[],
  -- The error message of the request. It is NULL if there was no
  -- error. The `failed` filter of ListLogs uses this column.
  error        TEXT,
  -- The expiry time of the credential that the login of a Login row
  -- gave. For a session, that is the login time plus the TTL of the
  -- session JWT. For a workload exchange, that is the login time
  -- plus the TTL of the rule, and the TTL of the JWT is the
  -- maximum.
  --
  -- Cicada sets it at the time of the login, and a subsequent
  -- change of the rule or of the config does not change it. If an
  -- admin disables the rule or its issuer, the access stops before
  -- that time. Only Login rows have a value.
  login_expires_at  TIMESTAMPTZ,
  CONSTRAINT logs_login_expires CHECK (
    login_expires_at IS NULL OR operation = 'Login'
  ),
  -- The read dedupe by time window. When the same client reads the
  -- same resource again without an error, the reads go into one
  -- row. The count of that row increases, and its updated_at is the
  -- time of the last read. read_window is a part of the key of such
  -- rows. It is the record time, truncated to the dedupe window
  -- (db/query/log.rs). Many reads in a short time make a maximum of
  -- one row for each window.
  --
  -- Writes and reads with an error keep one row for each request,
  -- with a NULL read_window. Each error must have its row.
  count        BIGINT NOT NULL DEFAULT 1,
  read_window  TIMESTAMPTZ,
  created_at   TIMESTAMPTZ NOT NULL,
  updated_at   TIMESTAMPTZ NOT NULL
);

-- The logs list sorts by created_at, newest first, and reads this
-- ascending index from the end. A descending index on one column
-- gets each INSERT on its leftmost leaf, and that leaf splits
-- 50/50. This index is also for the retention delete and the
-- activity windows of the dashboard. The actor filter and the
-- target filter select a part of the list, and their indexes also
-- contain created_at for the sort.
CREATE INDEX logs_created_at ON logs(created_at);
CREATE INDEX logs_actor ON logs(actor_id, created_at DESC);
CREATE INDEX logs_target ON logs(target_id, created_at DESC)
  WHERE target_id IS NOT NULL;
-- This index is for the target_names filter. A provider from the
-- Cicada config file has no row. Cicada records and shows a login
-- through such a provider by the name of the provider.
CREATE INDEX logs_target_name ON logs(target_name, created_at DESC)
  WHERE target_name IS NOT NULL;
-- This index is for a filter by target kinds only
-- (`target_type = ANY($kinds)`), without a target filter or an
-- actor filter that selects a smaller number of rows. In a large
-- audit log, a kind can have a small number of rows. Without the
-- index, a query for that kind reads logs_created_at through all
-- the other rows.
CREATE INDEX logs_target_type ON logs(target_type, created_at DESC)
  WHERE target_type IS NOT NULL;
CREATE INDEX logs_target_filesystem
  ON logs(target_filesystem, created_at DESC)
  WHERE target_filesystem IS NOT NULL;
-- This index is for the environment id part of the target filter
-- (`target_environments && $ids`).
CREATE INDEX logs_target_environments
  ON logs USING GIN (target_environments)
  WHERE target_environments IS NOT NULL;
-- This index is for the ips filter (`ip <<= ANY($ranges)`). It is a
-- GiST index with inet_ops and not a btree. A btree changes `<<=`
-- into an index range only for one constant network. With GiST, the
-- array filter is a bitmap scan: one index search for each range.
CREATE INDEX logs_ip ON logs USING GIST (ip inet_ops);
-- This index is for the sort by method: by method first, and then
-- newest first in a method. `logs` is the table with the most
-- writes. Cicada keeps its rows for audit_log_retention_days, and
-- permanently at 0. Without this index, each page with a sort by
-- method is a full scan and a top-N sort.
--
-- The index agrees fully with the ascending sort. The descending
-- sort reads the index from the end. That gives the correct
-- sequence of the methods, but the opposite created_at sequence in
-- each method. To correct that, the first page reads and sorts the
-- full group of its method. That is a small quantity of work while
-- no method has most of the rows of the table. The alternative is a
-- second index.
CREATE INDEX logs_method ON logs (method, created_at DESC);
-- This index is for the Logins tab (ListLogs with
-- `operation = 'Login'`). The logins can be a small part of the
-- audit log. Without the index, the query reads logs_created_at
-- through all the other rows. The index is ascending, the same as
-- logs_created_at.
CREATE INDEX logs_login ON logs(created_at) WHERE operation = 'Login';
-- This index is for the requests with an error (ListLogs with
-- `failed = true`). The dashboard counts them as errors. They are
-- also a small part of the audit log. The index is ascending, the
-- same as logs_created_at. The requests without an error are most
-- of the audit log, and their query reads logs_created_at.
CREATE INDEX logs_failed ON logs(created_at) WHERE error IS NOT NULL;
-- This index is for the writes in the audit log, newest first
-- (ListLogs with the operations 'Create', 'Update', 'Archive', and
-- 'Delete'). The topbar notifications of the UI poll this list. On
-- an instance where the devices usually read, the writes are also a
-- small part of the audit log. The index is ascending, the same as
-- logs_created_at.
CREATE INDEX logs_writes ON logs(created_at)
  WHERE operation IN ('Create', 'Update', 'Archive', 'Delete');

-- The text for the search of the `terms` filter. It contains the
-- method, the actor name, the target name, the IP address, and the
-- error message of the request. Because it contains the error
-- message, a term can select the requests with one type of error.
-- host() gives the address without a /32 suffix.
--
-- The error is the full cause chain of the request, with no length
-- limit, and it can contain the response body of a provider. The
-- filter uses only its first 1024 characters. That part contains
-- the message that the client received. The limit also sets a
-- maximum for the data that each row with an error adds to the
-- trigram index.
--
-- Cicada calculates the text and does not store it. A stored column
-- contains the data of these columns again in each row,
-- approximately one fifth of the row size, and each list reads it.
-- The logs_search_trgm index contains the trigrams. A filter
-- calculates the text with the same function (query::log). This
-- lets the planner use the index for the filter.
--
-- Because the body is a standard SQL body, Postgres resolves its
-- functions when it makes this function, the same as for
-- log_environments_digest.
CREATE FUNCTION log_search_text(
  method TEXT, actor_name TEXT, target_name TEXT, ip INET, error TEXT
) RETURNS TEXT
LANGUAGE sql IMMUTABLE PARALLEL SAFE
RETURN method || ' ' || actor_name || ' ' || coalesce(target_name, '')
  || ' ' || host(ip) || ' ' || left(coalesce(error, ''), 1024);

-- This index is for the `terms` filter (refer to the trigram
-- indexes at the top of this file).
CREATE INDEX logs_search_trgm ON logs USING GIN (
  log_search_text(method, actor_name, target_name, ip, error)
    gin_trgm_ops
);

-- A value with a constant size that replaces target_environments in
-- the read dedupe key. It is the sha256 of the ids in sequence,
-- with ',' between them. A NULL element (a reference that Cicada
-- did not resolve) becomes 'null' in the digest input. Because
-- 'null' is not the text of a UUID, it is different from all ids
-- and from a missing element. Cicada keeps the digest as its 32
-- bytes, which is half the size of its hex text.
--
-- For an empty array, the digest input is ''. For a NULL array, the
-- result is NULL, and NULLS NOT DISTINCT puts the rows that are
-- related to no environment into one group.
--
-- The array cannot be the key. An interpolated read can have a
-- large number of environments, with their ancestors, and a btree
-- entry has a maximum of approximately 2.7 kB. Above that maximum,
-- the INSERT gets an error (54000), and then Cicada cannot record
-- the audit row of the read.
--
-- The function is IMMUTABLE, because an index expression must be
-- IMMUTABLE. In general, array_to_string and convert_to are only
-- STABLE: the output of an element type can change with settings,
-- and a conversion can change with the database encoding. But the
-- text of a UUID is constant ASCII, and sha256 is IMMUTABLE. For
-- UUID[], only the argument has an effect on the result.
--
-- The function uses sha256 and not md5, because Postgres in FIPS
-- mode rejects md5. With md5, the audit INSERT of each read with
-- dedupe gets an error there.
--
-- Because the function is IMMUTABLE and its body is STABLE, the
-- planner does not inline it. The index and the ON CONFLICT arbiter
-- of create_log use the function call, and create_log has this same
-- expression. The body is a standard SQL body. Postgres resolves
-- its functions when it makes this function, and the search_path at
-- the time of a function call cannot change them. Index maintenance
-- operates with a restricted search_path.
CREATE FUNCTION log_environments_digest(ids UUID[]) RETURNS BYTEA
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
RETURN sha256(convert_to(array_to_string(ids, ',', 'null'), 'UTF8'));

-- The arbiter of the INSERT .. ON CONFLICT upsert of create_log.
-- With NULLS NOT DISTINCT, NULL target columns are equal. This
-- makes the dedupe applicable to reads without a target, and to
-- references by id only or by name only. Without it, each such read
-- makes a new row.
--
-- The interpolated environments are a part of the key, as their
-- digest (refer to log_environments_digest). A read of the same
-- file with a different set of environments shows different
-- secrets, and it gets a different row. The client IP address is
-- also a part of the key. If the same client reads from a second
-- address, the read gets a second row. A new source address always
-- has a new row and is not in the count of a different row.
--
-- Each part of the key has a maximum size. The digest has a
-- constant size. create_log cuts target_name to 1 kB
-- (MAX_LOG_TARGET_NAME_BYTES in db/query/log.rs). The method is one
-- of the request names of the API.
CREATE UNIQUE INDEX logs_read_dedupe ON logs (
  actor_id, method, target_type, target_id, target_name,
  log_environments_digest(target_environments), ip, read_window
) NULLS NOT DISTINCT
WHERE read_window IS NOT NULL;

-- The database sets updated_at on each UPDATE. The value is always
-- correct, also when a query does not set it. Users see the value:
-- Periphery shows the updated_at of a node as the mtime of the
-- file. The updated_at of a node or a secret is also the content
-- cache key of Periphery and an input of
-- GetEnvironmentsFingerprint. As a result, each content write must
-- change it. A rewrap or a cipher conversion does not change the
-- contents and must not change it (refer to
-- envelope_bump_updated_at).
--
-- A cipher conversion (encryption::conversion) encrypts the same
-- contents again with a new data key and a new nonce. A trigger
-- cannot see the difference from a content write unless it decrypts
-- the data. To show the difference, each write of a cipher
-- conversion sets `cicada.cipher_conversion` for its transaction
-- (query::conversion). Then the triggers that follow keep the
-- updated_at of the row if only the envelope changed.

CREATE FUNCTION bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

-- For the login_providers table and the trusted_issuers table,
-- which have a credential envelope. Each UPDATE changes updated_at,
-- but a rewrap of the credential does not. This is the same as for
-- the envelope tables (refer to envelope_bump_updated_at). A key
-- rotation moves the wrapped data key to a different master key.
-- The ciphertext and the nonce stay the same, and no other column
-- changes. That is not a change of the row.
--
-- A cipher conversion of the credential is also not a change of the
-- row (refer to the comment before bump_updated_at). The rows are
-- small, and the trigger compares the full rows as JSON. The
-- providers table does the same in providers_bump_updated_at.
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
-- users.workload_subject is telemetry: it tells which workload used
-- the user last. Each token exchange writes it again, and many
-- repositories and refs can agree with one rule. Each TOTP login
-- writes users.totp_last_step. These writes are not a change of the
-- user. A write that changes only these columns does not change
-- updated_at, the same as for devices.last_seen_at.
CREATE FUNCTION users_bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS
$$
BEGIN
  IF to_jsonb(NEW)
       - ARRAY['updated_at', 'workload_subject', 'totp_last_step']
     IS DISTINCT FROM
     to_jsonb(OLD)
       - ARRAY['updated_at', 'workload_subject', 'totp_last_step']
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
-- Cicada only makes and deletes hook_runs rows. The table has the
-- trigger because all the tables with updated_at must have it, and
-- schema_checks makes sure of this.
CREATE TRIGGER hook_runs_updated_at
  BEFORE UPDATE ON hook_runs
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
-- devices.last_seen_at is telemetry and not a change of the device.
-- A write that changes only this column does not change updated_at.
-- The UI shows updated_at as the time of the last change of the
-- device. The trigger compares the rows without the telemetry
-- column, the same as the filesystem trigger and the provider
-- trigger. As the default, a write to a column that a subsequent
-- migration adds changes updated_at.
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
-- The sync status columns are also telemetry:
-- filesystems.synced_commit, filesystems.last_sync,
-- filesystems.last_error, and providers.last_sync. The provider
-- poll writes them in each cycle. If each of those writes changes
-- updated_at, the time of the last change is incorrect for the
-- filesystems with a source and for their providers.
--
-- The same as the devices trigger, these two triggers compare the
-- rows without the status columns. As the default, a write to a
-- column that a subsequent migration adds changes updated_at. Only
-- a new status column must go into the list of ignored columns. A
-- rewrap or a cipher conversion of the credential of a provider is
-- also not a change (refer to credential_bump_updated_at).
--
-- The updated_at of a provider is a part of the fingerprint of each
-- environment that has a mapping through it. A change of updated_at
-- that is not necessary causes remote Cicadas and devices to render
-- all those environments again.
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
-- For the envelope tables (secrets, nodes, checkpoints). Each
-- UPDATE changes updated_at, and that includes an UPDATE that
-- changes no column. Only these three UPDATEs do not change it:
--
-- * a rewrap
-- * a cipher conversion
-- * an UPDATE that only sets or clears the synced marker of a node.
--
-- A rewrap moves the envelope of a row to a different master key:
-- it writes a new wrapped data key for the same ciphertext. The key
-- rotations do this (rewrap_data_key_if): the rotation of a key, an
-- environment, or a filesystem, and the move of a subtree. The
-- checkpoints move with their secret or file.
-- UpdateCheckpointEncryptionKey also does this. The contents do not
-- change. If a rewrap changes updated_at, the devices get each
-- rotated secret and file again, and the fingerprints of the
-- environments change, without a cause.
--
-- The trigger identifies a rewrap and does not read the data. In a
-- rewrap, the wrapped data key changes, the nonce of the ciphertext
-- does not change, and no other column changes. Each encryption of
-- contents uses a new data key and a new nonce. That is applicable
-- to a content write and to a rotation that encrypts the contents
-- again.
--
-- A cipher conversion uses a new nonce, the same as a content
-- write. The trigger identifies it by the
-- `cicada.cipher_conversion` setting of its transaction (refer to
-- the comment before bump_updated_at). It keeps updated_at if only
-- the envelope changed.
--
-- The release of a source clears all the synced markers of the
-- filesystem (filesystem_source.rs). If that changes updated_at,
-- the devices get the full tree again, although no contents
-- changed.
--
-- The trigger compares copies of the rows. In the copies,
-- updated_at, the key half of the envelope, and the ciphertext with
-- its nonce are NULL. If the trigger compares the ciphertext,
-- Postgres must detoast it: a full file for each rewrapped row.
CREATE FUNCTION envelope_bump_updated_at() RETURNS trigger
LANGUAGE plpgsql AS
$$
DECLARE
  new_row RECORD;
  old_row RECORD;
BEGIN
  -- The IF statements are nested, because Postgres can plan an
  -- expression with synced_oid only for the nodes table.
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

-- Makes sure that no write adds a reference to an archived
-- encryption key. The archive of a key is only possible while no
-- active item refers to the key. The in-use check of
-- batch_delete_encryption_keys_checked makes that decision while it
-- has the key row locked FOR UPDATE. Cicada does not load an
-- archived key until its restore, and it reads new data with an
-- archived key as not initialized.
--
-- A write does the check of its key before its transaction, because
-- it encrypts the data first. A provider sync encrypts a full chunk
-- of its list. An archive can occur between that check and the
-- transaction, and the foreign key does not reject the write then.
-- The reference check of the foreign key gets a FOR KEY SHARE lock,
-- and waits for an archive that has the key row locked. Then it
-- accepts the archived row, because the row is in the table.
--
-- This trigger gets the same lock and reads the row that the lock
-- is on. At READ COMMITTED, a lock that waited gives the row that
-- the archive wrote. There are two possible results:
--
-- * A write that locks the key first is an active reference. The
--   in-use check of the archive waits for it and sees it.
-- * Cicada rejects a write that follows the archive: a 409 on
--   'encryption_key_active', through conflict_on_unique_violation.
--
-- The trigger is on each column that identifies the key that
-- encrypts data or a credential: secrets, nodes, checkpoints, the
-- default keys of environments and filesystems, the credentials of
-- the providers, the app secrets, and the shares of Split keys. It
-- operates on an INSERT and when a row moves to a different key. A
-- write that keeps the key of its row adds no reference. The
-- archive of the key was only possible after the archive of that
-- row or its move to a different key. A restore moves no key, and
-- it does the check of its keys in ensure_keys_active.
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
  -- The WHERE has no `archived` filter. Postgres does not lock a
  -- row that the filter removes on the snapshot of the statement.
  -- Then the wait and the read after the wait do not occur.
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
