-- Filesystem providers: external sources (Git repositories) that
-- populate whole filesystems by materialized sync. A provider
-- claims filesystems through the junction below; each claim maps
-- a repo subfolder (at a branch / tag, or the remote HEAD) onto
-- one filesystem. Core reconciles the git tree into ordinary
-- node rows — encrypted at rest, interpolation-eligible — so
-- devices and every existing subsystem see plain nodes. Git is
-- the source of truth: node-tree writes on claimed filesystems
-- are rejected, deletions in git archive nodes, and no
-- checkpoints are written (git already is the history).

CREATE TABLE filesystem_providers (
  id                  UUID PRIMARY KEY,
  name                TEXT NOT NULL,
  kind                TEXT NOT NULL CHECK (kind IN ('Git')),
  -- The https clone URL (or a local path, for tests).
  endpoint            TEXT NOT NULL,
  -- The default branch / tag claims sync from.
  -- NULL = the remote HEAD.
  git_ref             TEXT,
  -- Seconds between automatic syncs. 0 = manual Refresh only.
  poll_interval_secs  BIGINT NOT NULL DEFAULT 300,
  -- The credential (an https token) is optional — public
  -- repositories need none — and stored one of two ways, see
  -- secret_providers (migration 0012): a file on the Core host
  -- (token_path), or inline, envelope encrypted under an
  -- encryption key.
  token_path          TEXT,
  encryption_key      UUID
    REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  credential_key         TEXT,
  credential_key_nonce   TEXT,
  credential_data        TEXT,
  credential_data_nonce  TEXT,
  CONSTRAINT filesystem_providers_credential_envelope CHECK (
    (
      credential_key IS NULL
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
  -- Fetch-level status: when the repo was last fetched, and the
  -- error when the last sync failed before reaching the claims.
  last_fetch          TIMESTAMPTZ,
  last_error          TEXT,
  -- Archive-before-delete, see filesystems.archived. Archiving
  -- stops syncing but KEEPS the claims (they carry the per-claim
  -- config), unlike secret provider environment claims.
  archived            TIMESTAMPTZ,
  created_at          TIMESTAMPTZ NOT NULL,
  updated_at          TIMESTAMPTZ NOT NULL
);

CREATE UNIQUE INDEX filesystem_providers_name_active
  ON filesystem_providers(name) WHERE archived IS NULL;

-- Serves the terms filter / search, see migration 0007.
CREATE INDEX filesystem_providers_name_trgm
  ON filesystem_providers USING GIN (name gin_trgm_ops);

CREATE INDEX filesystem_providers_encryption_key
  ON filesystem_providers(encryption_key)
  WHERE encryption_key IS NOT NULL;

CREATE TRIGGER filesystem_providers_updated_at
  BEFORE UPDATE ON filesystem_providers
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();

-- The claims. The primary key on filesystem makes "one provider
-- per filesystem" a database constraint. Rows are the per-claim
-- config (subpath / ref override) plus sync status, so they
-- survive the provider's archive and cascade with its purge (or
-- with the filesystem's purge).
CREATE TABLE filesystem_provider_filesystems (
  filesystem     UUID PRIMARY KEY
    REFERENCES filesystems(id) ON DELETE CASCADE,
  provider_id    UUID NOT NULL
    REFERENCES filesystem_providers(id) ON DELETE CASCADE,
  -- The repo subfolder this filesystem materializes.
  -- '' = the repo root.
  subpath        TEXT NOT NULL DEFAULT '',
  -- Branch / tag override. NULL = the provider's git_ref.
  git_ref        TEXT,
  -- The commit of the last successful sync, for change detection.
  synced_commit  TEXT,
  last_sync      TIMESTAMPTZ,
  last_error     TEXT
);

CREATE INDEX filesystem_provider_filesystems_provider
  ON filesystem_provider_filesystems(provider_id);

-- The git blob a synced node's data came from, written by the
-- reconciler: diffs compare blob ids instead of decrypting file
-- contents. NULL on hand-managed nodes.
ALTER TABLE nodes ADD COLUMN synced_oid TEXT;
