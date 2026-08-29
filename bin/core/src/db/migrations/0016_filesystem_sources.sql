-- Filesystem sources: move the repository off the provider and
-- onto the filesystem. A filesystem provider is now just the git
-- host — base endpoint + credential — shared by any number of
-- repositories, so one token serves all of them. Each filesystem
-- names its own repository (plus ref / subfolder) in the
-- filesystem_sources extension table below (renamed from the
-- filesystem_provider_filesystems junction; the primary key on
-- filesystem keeps "one source per filesystem" a database
-- constraint).

ALTER TABLE filesystem_provider_filesystems
  RENAME TO filesystem_sources;
ALTER INDEX filesystem_provider_filesystems_provider
  RENAME TO filesystem_sources_provider;
ALTER TABLE filesystem_sources
  RENAME CONSTRAINT filesystem_provider_filesystems_pkey
  TO filesystem_sources_pkey;
ALTER TABLE filesystem_sources
  RENAME CONSTRAINT filesystem_provider_filesystems_filesystem_fkey
  TO filesystem_sources_filesystem_fkey;
ALTER TABLE filesystem_sources
  RENAME CONSTRAINT filesystem_provider_filesystems_provider_id_fkey
  TO filesystem_sources_provider_id_fkey;

-- The repository path on the provider, appended to its endpoint
-- to form the clone URL. Eg. 'org/configs' on
-- 'https://github.com'.
ALTER TABLE filesystem_sources
  ADD COLUMN repo TEXT NOT NULL DEFAULT '';

-- Carry the existing per-repo state down from the providers:
-- each provider's endpoint was the full clone URL, so its
-- repository moves onto its claims, and the provider-level
-- default ref collapses into the rows (the effective ref was
-- COALESCE(claim, provider)). Sync status stays valid — the rows
-- still point at the same repository content.
--
-- Endpoint forms (0015 allowed all of these): an https-style
-- `scheme://host/path` URL splits at the host; a `file://` URL or
-- a bare local path (tests) splits at the last path component.
UPDATE filesystem_sources s SET
  repo = trim(both '/' from CASE
    WHEN p.endpoint ~* '^file://'
      OR p.endpoint !~ '^[a-zA-Z][a-zA-Z0-9+.-]*://'
      THEN substring(p.endpoint from '[^/]+/?$')
    ELSE regexp_replace(
      p.endpoint, '^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]*', '')
  END),
  git_ref = COALESCE(s.git_ref, p.git_ref)
FROM filesystem_providers p
WHERE p.id = s.provider_id;

-- Cut the providers down to the host: strip the repository from
-- the endpoint, and drop the per-repo state (default ref and the
-- fetch error — fetch outcomes now land on the sources). The
-- fetch timestamp stays, renamed: it schedules the provider's
-- automatic syncs. The COALESCE keeps an endpoint this cannot
-- parse unchanged (never NULL); a provider with no claims keeps
-- no record of its old repository path — it must be re-entered
-- on the filesystems that source from it.
UPDATE filesystem_providers SET endpoint = COALESCE(
  CASE
    WHEN endpoint ~* '^file://'
      OR endpoint !~ '^[a-zA-Z][a-zA-Z0-9+.-]*://'
      THEN NULLIF(regexp_replace(endpoint, '/[^/]+/?$', ''), '')
    ELSE substring(
      endpoint from '^[a-zA-Z][a-zA-Z0-9+.-]*://[^/]*')
  END,
  endpoint);
ALTER TABLE filesystem_providers RENAME COLUMN last_fetch TO last_sync;
ALTER TABLE filesystem_providers DROP COLUMN git_ref;
ALTER TABLE filesystem_providers DROP COLUMN last_error;

-- A source names a repository — enforce it structurally for new
-- rows (NOT VALID: a backfilled row from a degenerate endpoint
-- must not abort the migration; it will surface on its next
-- sync / edit instead).
ALTER TABLE filesystem_sources ALTER COLUMN repo DROP DEFAULT;
ALTER TABLE filesystem_sources
  ADD CONSTRAINT filesystem_sources_repo_not_empty
  CHECK (repo <> '') NOT VALID;
