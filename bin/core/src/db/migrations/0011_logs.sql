-- The audit trail: one row per read / write api request, recording
-- who (actor), when, and what (method + the resource addressed).
-- Requests addressing several resources (batch deletes, node
-- creates) produce one row per resource, so filtering by target_id
-- surfaces every operation that touched a resource.
--
-- Actor and target are snapshots, not foreign keys: audit rows
-- must outlive the resources they mention, so deleting a user or
-- filesystem never cascades here. Payloads are never stored —
-- secret values and file contents must not leak into the trail.

CREATE TABLE logs (
  id           UUID PRIMARY KEY,
  operation    TEXT NOT NULL CHECK (operation IN ('Read', 'Write')),
  -- The request method, eg. 'CreateSecret'.
  method       TEXT NOT NULL,
  actor_type   TEXT NOT NULL
    CHECK (actor_type IN ('User', 'Device', 'OnboardingKey')),
  actor_id     UUID NOT NULL,
  -- The username / device name at request time.
  actor_name   TEXT NOT NULL,
  -- The resource the request addressed, if any: kind, plus id
  -- and/or name depending on how the request referenced it.
  target_type  TEXT,
  target_id    UUID,
  target_name  TEXT,
  -- The error message when the request failed.
  error        TEXT,
  -- What the terms filter matches, see migration 0007.
  search_text  TEXT NOT NULL GENERATED ALWAYS AS (
    method || ' ' || actor_name || ' ' || coalesce(target_name, '')
  ) STORED,
  created_at   TIMESTAMPTZ NOT NULL,
  updated_at   TIMESTAMPTZ NOT NULL
);

-- The list orders by created_at DESC; the actor / target filters
-- narrow it, so those indexes carry the sort too.
CREATE INDEX logs_created_at ON logs(created_at DESC);
CREATE INDEX logs_actor ON logs(actor_id, created_at DESC);
CREATE INDEX logs_target ON logs(target_id, created_at DESC)
  WHERE target_id IS NOT NULL;

-- Serves the terms filter, see migration 0007.
CREATE INDEX logs_search_trgm
  ON logs USING GIN (search_text gin_trgm_ops);

CREATE TRIGGER logs_updated_at
  BEFORE UPDATE ON logs
  FOR EACH ROW EXECUTE FUNCTION bump_updated_at();
