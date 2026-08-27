-- Remote encryption key (OvhKms / Barbican / Vault) credentials
-- can now be stored on the database, envelope encrypted under a
-- local bootstrap key (Disk or Memory kind), as an alternative to
-- files on the Core host (token_path / certificate_path). A host
-- disk breach then yields no KMS credential and no master key
-- material: the credential ciphertext lives in the database, and
-- the bootstrap key file alone has nothing to decrypt. The
-- hierarchy is two levels by construction: bootstrap keys are
-- self-loading local kinds and never carry a credential.
--
-- The credential plaintext is a JSON object holding the parts the
-- kind uses: {"token": ...} and/or {"certificate": ...} (the
-- OvhKms mTLS certificate PEM with its private key appended).

ALTER TABLE encryption_keys
  -- The local key the inline credential is encrypted under.
  ADD COLUMN credential_encryption_key UUID
    REFERENCES encryption_keys(id) ON DELETE RESTRICT,
  -- The inline credential envelope, see nodes.data_*.
  ADD COLUMN credential_key TEXT,
  ADD COLUMN credential_key_nonce TEXT,
  ADD COLUMN credential_data TEXT,
  ADD COLUMN credential_data_nonce TEXT,
  -- The envelope is all-or-none, and needs its bootstrap key.
  ADD CONSTRAINT encryption_keys_credential_envelope CHECK (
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
      AND credential_encryption_key IS NOT NULL
    )
  );

CREATE INDEX encryption_keys_credential_encryption_key
  ON encryption_keys(credential_encryption_key)
  WHERE credential_encryption_key IS NOT NULL;
