-- Secret provider inline credentials: the provider credential
-- (Vault token / AppRole secret id, Barbican application
-- credential secret) can now be stored on the database, envelope
-- encrypted under an encryption key, as an alternative to a file
-- on the Core host referenced by token_path. Exactly one of the
-- two sources is set per provider. Encryption keys themselves
-- keep their credentials on disk: they are the root of trust the
-- inline credentials are encrypted under.

ALTER TABLE secret_providers
  ALTER COLUMN token_path DROP NOT NULL;

ALTER TABLE secret_providers
  -- The encryption key the inline credential is encrypted under.
  ADD COLUMN encryption_key UUID
    REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  -- The inline credential envelope, see nodes.data_*.
  ADD COLUMN credential_key TEXT,
  ADD COLUMN credential_key_nonce TEXT,
  ADD COLUMN credential_data TEXT,
  ADD COLUMN credential_data_nonce TEXT,
  -- The envelope is all-or-none, and needs its encryption key.
  ADD CONSTRAINT secret_providers_credential_envelope CHECK (
    (
      credential_key IS NULL
      AND credential_key_nonce IS NULL
      AND credential_data IS NULL
      AND credential_data_nonce IS NULL
    ) OR (
      credential_key IS NOT NULL
      AND credential_key_nonce IS NOT NULL
      AND credential_data IS NOT NULL
      AND credential_data_nonce IS NOT NULL
      AND encryption_key IS NOT NULL
    )
  );
