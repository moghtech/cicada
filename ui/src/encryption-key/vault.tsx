import { PasswordInput, TextInput } from "@mantine/core";
import { InfoRow } from ".";
import type { EncryptionKeyKindModule } from ".";

/** Everything HashiCorp Vault / OpenBao specific in the frontend:
 * create form fields + validation, and the key page config summary. */
export const Vault: EncryptionKeyKindModule = {
  description:
    "Stored as a KV v2 secret in a HashiCorp Vault or OpenBao, fetched through the Vault API automatically on startup.",
  initialValues: {
    endpoint: "",
    kms_id: "",
    token_path: "",
    credential: "",
  },
  validate: {
    endpoint: (endpoint) =>
      endpoint?.trim() ? null : "Vault address is required for Vault keys",
    credential: (credential, values) =>
      values.credential_source === "Database" && !credential
        ? "Token is required for Vault keys"
        : null,
    token_path: (token_path, values) =>
      values.credential_source === "File" && !token_path?.trim()
        ? "Token file path is required for Vault keys"
        : null,
    path: (path) => {
      const trimmed = path?.trim().replace(/^\/+|\/+$/g, "") ?? "";
      if (!trimmed) return "KV path is required for Vault keys";
      if (!trimmed.includes("/")) {
        return "KV path needs the full location of the key secret (mount/sub/path)";
      }
      return null;
    },
  },
  secretFields: ["credential"],
  // The create response returns the raw key once, worth saving as a
  // disaster recovery backup in case Vault access is ever lost.
  showCreatedKey: true,
  initializable: true,
  Fields: ({ form, credentialSource, credentialSelect }) => (
    <>
      <TextInput
        {...form.getInputProps("endpoint")}
        withAsterisk
        label="Vault Address"
        placeholder="https://vault.example.com:8200"
        key={form.key("endpoint")}
      />
      <TextInput
        {...form.getInputProps("kms_id")}
        label="AppRole Role ID (Optional)"
        placeholder="Log in via AppRole instead of a static token"
        key={form.key("kms_id")}
      />
      {credentialSelect}
      {credentialSource === "Database" ? (
        <PasswordInput
          {...form.getInputProps("credential")}
          withAsterisk
          label="Token / Secret ID"
          placeholder="Vault token (or AppRole secret id)"
          key={form.key("credential")}
        />
      ) : (
        <TextInput
          {...form.getInputProps("token_path")}
          withAsterisk
          label="Token / Secret ID File Path"
          placeholder="Path to Vault token (or AppRole secret id) file on the Core host"
          key={form.key("token_path")}
        />
      )}
      <TextInput
        {...form.getInputProps("path")}
        withAsterisk
        label="KV Path"
        placeholder="secret/cicada/master-key"
        description="The KV v2 location to hold the key. An existing key secret there is loaded instead."
        key={form.key("path")}
      />
    </>
  ),
  Info: ({ encryptionKey }) => (
    <>
      {encryptionKey.endpoint && (
        <InfoRow label="Vault Address">{encryptionKey.endpoint}</InfoRow>
      )}
      {encryptionKey.kms_id && (
        <InfoRow label="AppRole Role ID">{encryptionKey.kms_id}</InfoRow>
      )}
      {encryptionKey.token_path && (
        <InfoRow label={encryptionKey.kms_id ? "Secret ID File" : "Token File"}>
          {encryptionKey.token_path}
        </InfoRow>
      )}
    </>
  ),
};
