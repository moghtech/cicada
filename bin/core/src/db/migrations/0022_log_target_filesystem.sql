-- One row per node operation: node targeted rows carry their
-- owning filesystem in target_filesystem instead of fanning out a
-- second Filesystem targeted "satellite" row. The ListLogs target
-- filter matches target_id OR target_filesystem, so filtering by
-- a filesystem still surfaces all node activity, now showing the
-- node rows themselves. A Filesystem targeted row therefore
-- always means the request addressed the filesystem itself.
--
-- Historical satellite rows are left in place: they are not
-- reliably distinguishable from genuine filesystem targets (a
-- MoveNode destination, UpdateNodeDataBytes), and they keep old
-- node activity — whose rows predate target_filesystem —
-- reachable under the filesystem filter.

ALTER TABLE logs ADD COLUMN target_filesystem UUID;

-- Serves the target filter's OR arm alongside logs_target.
CREATE INDEX logs_target_filesystem
  ON logs(target_filesystem, created_at DESC)
  WHERE target_filesystem IS NOT NULL;
