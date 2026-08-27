-- Name searches — the `terms` filter on every List* endpoint
-- (`name ILIKE ALL(...)`) and the Search endpoint's substring +
-- similarity matching — cannot use btree indexes (patterns are not
-- left-anchored). Trigram GIN indexes serve both. pg_trgm is a
-- trusted contrib extension, bundled in the standard postgres
-- images and available on managed providers.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX nodes_name_trgm
  ON nodes USING GIN (name gin_trgm_ops);
CREATE INDEX secrets_name_trgm
  ON secrets USING GIN (name gin_trgm_ops);
CREATE INDEX checkpoints_name_trgm
  ON checkpoints USING GIN (name gin_trgm_ops);
CREATE INDEX filesystems_name_trgm
  ON filesystems USING GIN (name gin_trgm_ops);
CREATE INDEX encryption_keys_name_trgm
  ON encryption_keys USING GIN (name gin_trgm_ops);
CREATE INDEX policies_name_trgm
  ON policies USING GIN (name gin_trgm_ops);
CREATE INDEX users_username_trgm
  ON users USING GIN (username gin_trgm_ops);
CREATE INDEX devices_name_trgm
  ON devices USING GIN (name gin_trgm_ops);
CREATE INDEX onboarding_keys_name_trgm
  ON onboarding_keys USING GIN (name gin_trgm_ops);
CREATE INDEX api_keys_name_trgm
  ON api_keys USING GIN (name gin_trgm_ops);
