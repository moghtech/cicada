import { TextInput } from "@mantine/core";
import type { EncryptionKeyKindModule } from ".";

/** Everything Bitwarden / Vaultwarden specific about an External
 * key in the frontend: the vault item holding it. The connection
 * lives on the key provider. */
export const Bitwarden: EncryptionKeyKindModule = {
  description:
    "Stored as the password of a login item in a Bitwarden or Vaultwarden vault, fetched and decrypted through the key provider automatically on startup.",
  initialValues: {
    path: "",
  },
  validate: {
    path: (path) =>
      path?.trim()
        ? null
        : "Item name is required for keys on a Bitwarden provider",
  },
  // The create response returns the raw key once, worth saving as a
  // disaster recovery backup in case vault access is ever lost.
  showCreatedKey: true,
  Fields: ({ form }) => (
    <TextInput
      {...form.getInputProps("path")}
      withAsterisk
      label="Item"
      placeholder="cicada-master-key"
      description="The name of the vault item to hold the key, or id:<uuid> of an existing item. An item of that exact name is loaded instead; otherwise a login item is created in the personal vault."
      key={form.key("path")}
    />
  ),
};
