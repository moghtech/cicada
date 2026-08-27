-- The credential encryption key FK added in 0012 shipped without
-- an index (unlike its 0013 counterpart on encryption_keys), so
-- key usage / in-use queries and the ON DELETE RESTRICT check on
-- every key purge seq-scanned secret_providers.

CREATE INDEX secret_providers_encryption_key
  ON secret_providers(encryption_key)
  WHERE encryption_key IS NOT NULL;
