-- Secret mappings: split the instance-level resolution config off
-- the secret providers. A provider is now just the connection —
-- store endpoint + one credential — shared by any number of
-- mappings; each mapping names the remote location (mode + path
-- + field) and the secret environments it serves, so different
-- paths on the same store no longer need duplicate credentials.
--
-- Mappings are configuration and delete directly (no archive,
-- like policies). Environment exclusivity moves to the mappings:
-- the claims junction below is the sole source of truth for a
-- mapping's environments (no mirrored array column). Archiving a
-- provider suspends its mappings' resolution but keeps their
-- claims; purging it deletes them (cascade).

CREATE TABLE secret_mappings (
  id           UUID PRIMARY KEY,
  name         TEXT NOT NULL UNIQUE,
  provider_id  UUID NOT NULL
    REFERENCES secret_providers(id) ON DELETE CASCADE,
  -- How variable names map onto the remote store: one remote
  -- secret holding all names as a map, or a remote secret per
  -- name under 'path'.
  mode         TEXT NOT NULL DEFAULT 'Map'
    CHECK (mode IN ('Map', 'Path')),
  -- Vault: KV v2 location 'mount/sub/path'. Barbican: the map
  -- secret name (Map mode) or the per-name prefix (Path mode).
  path         TEXT NOT NULL DEFAULT '',
  -- Path mode, Vault only: the key within each fetched KV secret
  -- holding the value.
  field        TEXT,
  created_at   TIMESTAMPTZ NOT NULL,
  updated_at   TIMESTAMPTZ NOT NULL
);

CREATE INDEX secret_mappings_provider
  ON secret_mappings(provider_id);

-- Serves the terms filter / search, see migration 0007.
CREATE INDEX secret_mappings_name_trgm
  ON secret_mappings USING GIN (name gin_trgm_ops);

CREATE TRIGGER secret_mappings_updated_at
  BEFORE UPDATE ON secret_mappings
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();

-- Carry the existing per-provider config down into one mapping
-- per provider, named after it. Names are unique among active
-- providers only, so archived providers' mappings disambiguate
-- with a short id suffix.
INSERT INTO secret_mappings
  (id, name, provider_id, mode, path, field, created_at, updated_at)
SELECT
  gen_random_uuid(),
  CASE WHEN p.archived IS NULL THEN p.name
    ELSE p.name || ' (' || left(p.id::text, 8) || ')' END,
  p.id, p.mode, p.path, p.field, now(), now()
FROM secret_providers p;

-- The environment claims move onto the mappings. The primary key
-- on environment keeps "no two mappings share an environment" a
-- database constraint.
ALTER TABLE secret_provider_environments
  RENAME TO secret_mapping_environments;
ALTER INDEX secret_provider_environments_provider
  RENAME TO secret_mapping_environments_mapping;
ALTER TABLE secret_mapping_environments
  RENAME COLUMN provider_id TO mapping_id;
ALTER TABLE secret_mapping_environments
  DROP CONSTRAINT secret_provider_environments_provider_id_fkey;
UPDATE secret_mapping_environments e SET mapping_id = m.id
  FROM secret_mappings m WHERE m.provider_id = e.mapping_id;
ALTER TABLE secret_mapping_environments
  ADD CONSTRAINT secret_mapping_environments_mapping_id_fkey
  FOREIGN KEY (mapping_id)
  REFERENCES secret_mappings(id) ON DELETE CASCADE;

-- Archived providers held no junction rows (the old model
-- released claims on archive; the new one keeps them): claim
-- their configured environments where still free, first come
-- first served.
INSERT INTO secret_mapping_environments (environment, mapping_id)
SELECT env, m.id
FROM secret_providers p
JOIN secret_mappings m ON m.provider_id = p.id,
LATERAL unnest(p.environments) AS env
WHERE p.archived IS NOT NULL
ON CONFLICT DO NOTHING;

-- Cut the providers down to the connection.
ALTER TABLE secret_providers DROP COLUMN mode;
ALTER TABLE secret_providers DROP COLUMN environments;
ALTER TABLE secret_providers DROP COLUMN path;
ALTER TABLE secret_providers DROP COLUMN field;
