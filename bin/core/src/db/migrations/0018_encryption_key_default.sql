-- Explicit default encryption key: 'is_default' marks the key used
-- for newly encrypted data when none is picked explicitly. At most
-- one key can hold the flag (partial unique index); when none does,
-- default selection falls back to the most recently created active
-- key, as before. Archiving a key clears the flag, so a restored
-- key comes back non-default.
ALTER TABLE encryption_keys
  ADD COLUMN is_default BOOLEAN NOT NULL DEFAULT FALSE;

CREATE UNIQUE INDEX encryption_keys_single_default
  ON encryption_keys (is_default) WHERE is_default;
