-- The old 'Disk' kind stored the key in the database row itself, so it
-- is renamed 'Database'. 'Disk' now means the key is loaded from a file
-- on the Core host's local disk, at the path stored on the record —
-- keeping the key off the database and avoiding key / data colocation.

ALTER TABLE encryption_keys
  DROP CONSTRAINT encryption_keys_kind_check;

UPDATE encryption_keys SET kind = 'Database' WHERE kind = 'Disk';

ALTER TABLE encryption_keys
  ADD CONSTRAINT encryption_keys_kind_check
  CHECK (kind IN ('Memory', 'Disk', 'Database'));

-- Disk kind: path to the base64 encoded key file on the Core host.
ALTER TABLE encryption_keys
  ADD COLUMN path TEXT;
