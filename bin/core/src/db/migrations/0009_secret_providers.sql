-- Secret providers: external secret managers (Vault / OpenBao,
-- OpenStack Barbican) resolved during file interpolation. A
-- provider claims one or more secret environments; a captured
-- variable resolves per requested environment in the usual order
-- (later environments win), with local secrets in an environment
-- taking precedence over the provider claiming it. Credentials
-- stay on the Core host as files referenced by token_path, never
-- in the database.

CREATE TABLE secret_providers (
  id              UUID PRIMARY KEY,
  name            TEXT NOT NULL,
  kind            TEXT NOT NULL CHECK (kind IN ('Vault', 'Barbican')),
  -- How variable names map onto the remote store: one remote
  -- secret holding all names as a map, or a remote secret per
  -- name under 'path'.
  mode            TEXT NOT NULL DEFAULT 'Map'
    CHECK (mode IN ('Map', 'Path')),
  -- The environments the provider serves. Source of truth for the
  -- provider config; active claims are mirrored (and exclusivity
  -- enforced) in secret_provider_environments.
  environments    TEXT[] NOT NULL DEFAULT '{}',
  endpoint        TEXT NOT NULL,
  -- Barbican: the Keystone identity endpoint.
  auth_endpoint   TEXT,
  -- Barbican: the Keystone application credential id (UUID).
  credential_id   TEXT,
  -- Path to the credential file on the Core host (Vault token /
  -- Barbican application credential secret).
  token_path      TEXT NOT NULL,
  -- Vault: KV v2 location 'mount/sub/path'. Barbican: the map
  -- secret name (Map mode) or the per-name prefix (Path mode).
  path            TEXT NOT NULL DEFAULT '',
  -- Path mode, Vault only: the key within each fetched KV secret
  -- holding the value.
  field           TEXT,
  -- How long fetched values are served from the Core memory cache
  -- before being fetched again, in seconds.
  cache_ttl_secs  BIGINT NOT NULL DEFAULT 120,
  -- Archive-before-delete, see filesystems.archived. Archiving
  -- releases the provider's environment claims.
  archived        TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL,
  updated_at      TIMESTAMPTZ NOT NULL
);

-- Names only need to be unique among the living, so an archived
-- provider never blocks creating (or restoring) one with its name.
CREATE UNIQUE INDEX secret_providers_name_active
  ON secret_providers(name) WHERE archived IS NULL;

-- Serves the terms filter / search, see migration 0007.
CREATE INDEX secret_providers_name_trgm
  ON secret_providers USING GIN (name gin_trgm_ops);

-- The active environment claims. The primary key on environment
-- makes "no two providers share an environment" a database
-- constraint: with a single provider per environment, the
-- resolution order during interpolation is always unambiguous.
-- Rows exist only for active providers (archiving deletes them,
-- restore re-inserts them).
CREATE TABLE secret_provider_environments (
  environment  TEXT PRIMARY KEY,
  provider_id  UUID NOT NULL
    REFERENCES secret_providers(id) ON DELETE CASCADE
);

CREATE INDEX secret_provider_environments_provider
  ON secret_provider_environments(provider_id);

CREATE TRIGGER secret_providers_updated_at
  BEFORE UPDATE ON secret_providers
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
