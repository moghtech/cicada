-- Flatten the filesystem source onto the filesystems table: the
-- 1:1 filesystem_sources extension table (0016) becomes plain
-- columns, so records and writes address the source fields
-- directly. `provider IS NOT NULL` means sourced; provider and
-- repo are set together (checked below); the sync status columns
-- are read-only through the API.

ALTER TABLE filesystems
  ADD COLUMN provider UUID REFERENCES filesystem_providers(id),
  ADD COLUMN repo TEXT,
  ADD COLUMN git_ref TEXT,
  ADD COLUMN subpath TEXT NOT NULL DEFAULT '',
  ADD COLUMN synced_commit TEXT,
  ADD COLUMN last_sync TIMESTAMPTZ,
  ADD COLUMN last_error TEXT;

UPDATE filesystems f SET
  provider = s.provider_id,
  repo = s.repo,
  git_ref = s.git_ref,
  subpath = s.subpath,
  synced_commit = s.synced_commit,
  last_sync = s.last_sync,
  last_error = s.last_error
FROM filesystem_sources s
WHERE s.filesystem = f.id;

DROP TABLE filesystem_sources;

-- A source names a provider AND a repository, or neither. (NOT
-- VALID like 0016's repo check: a degenerate 0016 backfill row
-- must not abort the migration.)
ALTER TABLE filesystems
  ADD CONSTRAINT filesystems_source_pair
  CHECK (
    (provider IS NULL AND repo IS NULL)
    OR (provider IS NOT NULL AND repo IS NOT NULL AND repo <> '')
  ) NOT VALID;

-- Serves the provider's sourced-filesystems listing, the sync
-- engine's source enumeration, and the purge release.
CREATE INDEX filesystems_provider ON filesystems(provider)
  WHERE provider IS NOT NULL;
