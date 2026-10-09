import { TextInput } from "@mantine/core";
import { vaultLocationError } from "@/kinds/shared/connections";
import type { EncryptionKeyKindModule } from ".";

/** Everything HashiCorp Vault / OpenBao specific about an External
 * key in the frontend: its KV location. The Vault connection
 * lives on the key provider. */
export const Vault: EncryptionKeyKindModule = {
  description:
    "Stored as a KV v2 secret in a HashiCorp Vault or OpenBao, fetched through the key provider automatically on startup.",
  initialValues: {
    path: "",
  },
  validate: {
    path: (path, _, provider) => {
      const trimmed = path?.trim().replace(/^\/+|\/+$/g, "") ?? "";
      if (!trimmed) return "KV path is required for keys on a Vault provider";
      // Core's rule: it stays under its mount, like a secret mapping's
      // path.
      const location = vaultLocationError(trimmed);
      if (location) return location;
      // Under the provider's KV mount the path is the location under
      // it; without one, its first segment names the mount.
      if (!provider?.kv_mount && !trimmed.includes("/")) {
        return "KV path needs the full location of the key secret (mount/sub/path)";
      }
      return null;
    },
  },
  // The create response returns the raw key once, worth saving as a
  // disaster recovery backup in case Vault access is ever lost.
  showCreatedKey: true,
  Fields: ({ form }) => (
    <TextInput
      {...form.getInputProps("path")}
      withAsterisk
      label="KV Path"
      placeholder="secret/cicada/master-key"
      description="The KV v2 location to hold the key: mount/sub/path, or sub/path under the provider's KV mount. An existing key secret there is loaded instead; any other secret there is never written over."
      key={form.key("path")}
    />
  ),
};
