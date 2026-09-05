import { TextInput } from "@mantine/core";
import { type SecretProviderKindModule } from ".";

/** Everything HashiCorp Vault / OpenBao specific in the frontend:
 * create form fields + validation. The KV locations live on the
 * provider's mappings. */
export const Vault: SecretProviderKindModule = {
  description:
    "The connection to a HashiCorp Vault or OpenBao KV v2 secrets engine. Mappings configure which KV paths serve which environments.",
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
  validate: {
    endpoint: (endpoint) =>
      endpoint?.trim() ? null : "Endpoint is required for Vault providers",
  },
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
};
