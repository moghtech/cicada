-- 'OvhKms' kind: the master key is wrapped (encrypted) by a service key
-- held in an OVHcloud KMS, and the wrapped blob is stored in the existing
-- 'key' column. The raw key only exists in Core memory after being
-- unwrapped through the KMS REST API, so database access alone is not
-- enough to decrypt, and no key material has to be re-entered on restart.

ALTER TABLE encryption_keys
  DROP CONSTRAINT encryption_keys_kind_check;

ALTER TABLE encryption_keys
  ADD CONSTRAINT encryption_keys_kind_check
  CHECK (kind IN ('Memory', 'Disk', 'Database', 'OvhKms'));

-- Remote KMS connection config. Non-secret: credentials stay on the
-- Core host as files referenced by path, like Disk kind key files.
ALTER TABLE encryption_keys
  ADD COLUMN endpoint TEXT,
  ADD COLUMN kms_id TEXT,
  ADD COLUMN key_id TEXT,
  ADD COLUMN token_path TEXT,
  ADD COLUMN certificate_path TEXT,
  ADD COLUMN certificate_key_path TEXT;
