-- 'Barbican' kind: the master key is stored as a secret in an
-- OpenStack Key Manager (Barbican), keeping only its secret ref in
-- the existing 'key' column — no key material touches the database
-- at all. The key is fetched through the Key Manager REST API
-- (authenticated against Keystone with an application credential)
-- on first use after each startup.

ALTER TABLE encryption_keys
  DROP CONSTRAINT encryption_keys_kind_check;

ALTER TABLE encryption_keys
  ADD CONSTRAINT encryption_keys_kind_check
  CHECK (kind IN ('Memory', 'Disk', 'Database', 'OvhKms', 'Barbican'));

-- The Keystone identity endpoint used to authenticate. Non-secret:
-- the application credential secret stays on the Core host as a
-- file referenced by token_path.
ALTER TABLE encryption_keys
  ADD COLUMN auth_endpoint TEXT;
