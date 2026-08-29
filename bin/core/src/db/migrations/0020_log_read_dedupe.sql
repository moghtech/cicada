-- Windowed read dedupe: repeated successful reads of the same
-- resource by the same client collapse into one row whose count
-- increments (updated_at tracks the latest read) instead of one
-- row per request. Rows are keyed by read_window: the request time
-- truncated to the dedupe window in Rust (db/query/log.rs), so a
-- burst of reads produces at most one row per window. Writes and
-- failed reads keep one row per request (read_window stays NULL):
-- every failure is worth its own record.

ALTER TABLE logs
  ADD COLUMN count BIGINT NOT NULL DEFAULT 1,
  ADD COLUMN read_window TIMESTAMPTZ;

-- The arbiter for create_log's INSERT .. ON CONFLICT upsert.
-- NULLS NOT DISTINCT makes NULL target columns compare equal
-- (target-less reads, id-only / name-only references), so those
-- rows dedupe too instead of always inserting.
CREATE UNIQUE INDEX logs_read_dedupe ON logs (
  actor_id, method, target_type, target_id, target_name, read_window
) NULLS NOT DISTINCT
WHERE read_window IS NOT NULL;
