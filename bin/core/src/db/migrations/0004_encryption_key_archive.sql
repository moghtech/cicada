-- Archive-before-delete for encryption keys: a first delete stamps
-- 'archived' (hiding the key from listings, search, startup
-- initialization and default key selection), a second delete removes
-- the row for real. A key can only be archived while nothing
-- references it, so an archived key guards no data and is not loaded
-- until restored.
ALTER TABLE encryption_keys
  ADD COLUMN archived TIMESTAMPTZ;

-- Name only unique among active keys, so archived keys never block
-- creating (or restoring) one with their name.
ALTER TABLE encryption_keys
  DROP CONSTRAINT encryption_keys_name_key;
CREATE UNIQUE INDEX encryption_keys_name_active
  ON encryption_keys (name) WHERE archived IS NULL;
