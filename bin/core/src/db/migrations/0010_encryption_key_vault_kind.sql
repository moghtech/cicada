-- 'Vault' kind: the master key is stored as a KV version 2 secret
-- in a HashiCorp Vault or OpenBao (identical API), keeping only
-- its KV location (`mount/sub/path`) in the existing 'key' column
-- — no key material touches the database at all. The key is
-- fetched through the Vault REST API (authenticated with a token
-- stored in a file on the Core host, in the existing 'token_path'
-- column) on first use after each startup.

ALTER TABLE encryption_keys
  DROP CONSTRAINT encryption_keys_kind_check;

ALTER TABLE encryption_keys
  ADD CONSTRAINT encryption_keys_kind_check
  CHECK (kind IN ('Memory', 'Disk', 'Database', 'OvhKms', 'Barbican', 'Vault'));
