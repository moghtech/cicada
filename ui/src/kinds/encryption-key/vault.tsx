import { TextInput } from "@mantine/core";
import { Types } from "cicada_client";
import type { EncryptionKeyKindModule } from ".";

/** Everything HashiCorp Vault / OpenBao specific about a key in
 * the frontend: its KV location. The Vault connection lives on
 * the key provider. */
export const Vault: EncryptionKeyKindModule = {
  description:
    "Stored as a KV v2 secret in a HashiCorp Vault or OpenBao, fetched through the key provider automatically on startup.",
  providerKind: Types.KeyProviderKind.Vault,
  initialValues: {},
  validate: {
    path: (path) => {
      const trimmed = path?.trim().replace(/^\/+|\/+$/g, "") ?? "";
      if (!trimmed) return "KV path is required for Vault keys";
      if (!trimmed.includes("/")) {
        return "KV path needs the full location of the key secret (mount/sub/path)";
      }
      return null;
    },
  },
  // The create response returns the raw key once, worth saving as a
  // disaster recovery backup in case Vault access is ever lost.
  showCreatedKey: true,
  initializable: true,
  Fields: ({ form }) => (
    <TextInput
      {...form.getInputProps("path")}
      withAsterisk
      label="KV Path"
      placeholder="secret/cicada/master-key"
      description="The KV v2 location to hold the key. An existing key secret there is loaded instead."
      key={form.key("path")}
    />
  ),
};
