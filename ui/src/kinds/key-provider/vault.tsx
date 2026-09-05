import { PasswordInput, TextInput } from "@mantine/core";
import { type KeyProviderKindModule } from ".";

/** Everything HashiCorp Vault / OpenBao specific in the frontend:
 * create form fields + validation, and the provider page config
 * labels. The KV locations of the keys live on the encryption
 * keys. */
export const Vault: KeyProviderKindModule = {
  description:
    "The connection to a HashiCorp Vault or OpenBao, authenticated with a token or via AppRole. Keys created on it are stored as KV v2 secrets.",
  validate: {
    endpoint: (endpoint) =>
      endpoint?.trim() ? null : "Vault address is required for Vault providers",
    credential: (credential, values) =>
      values.credential_source === "Database" && !credential
        ? "Token is required for Vault providers"
        : null,
    token_path: (token_path, values) =>
      values.credential_source === "File" && !token_path?.trim()
        ? "Token file path is required for Vault providers"
        : null,
  },
  secretFields: ["credential"],
  Fields: ({ form }) => (
    <>
      <TextInput
        {...form.getInputProps("endpoint")}
        withAsterisk
        label="Vault Address"
        placeholder="https://vault.example.com:8200"
        key={form.key("endpoint")}
      />
      <TextInput
        {...form.getInputProps("credential_id")}
        label="AppRole Role ID (Optional)"
        placeholder="Log in via AppRole instead of a static token"
        key={form.key("credential_id")}
      />
    </>
  ),
  CredentialFields: ({ form, credentialSource }) =>
    credentialSource === "Database" ? (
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
    ),
  labels: {
    endpoint: "Vault Address",
    endpointPlaceholder: "https://vault.example.com:8200",
    endpointDescription: "The Vault / OpenBao server address.",
    credentialId: {
      label: "AppRole Role ID",
      placeholder: "Log in via AppRole instead of a static token",
      description:
        "Optional. When set, the credential is the AppRole secret id and the provider logs in through auth/approle/login. Empty: a static token.",
    },
    credential: "Token / Secret ID",
    credentialPlaceholder: "Vault token (or AppRole secret id)",
    tokenPath: "Token / Secret ID File Path",
    tokenPathPlaceholder:
      "Path to Vault token (or AppRole secret id) file on the Core host",
  },
};
