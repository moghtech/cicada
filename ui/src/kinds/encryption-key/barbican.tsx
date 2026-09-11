import type { EncryptionKeyKindModule } from ".";

/** Everything OpenStack Key Manager (Barbican) specific about an
 * External key in the frontend. The key is a Key Manager secret
 * located by its ref on the row; the connection lives on the key
 * provider. */
export const Barbican: EncryptionKeyKindModule = {
  description:
    "Stored as a secret in an OpenStack Key Manager (Barbican), fetched through the key provider automatically on startup.",
  initialValues: {},
  validate: {},
  // The create response returns the raw key once, worth saving as a
  // disaster recovery backup in case Key Manager access is ever lost.
  showCreatedKey: true,
};
