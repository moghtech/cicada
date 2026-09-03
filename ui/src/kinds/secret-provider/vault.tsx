import { TextInput } from "@mantine/core";
import { InfoRow } from "@/components/info-row";
import { CredentialInfo, type SecretProviderKindModule } from ".";

/** Everything HashiCorp Vault / OpenBao specific in the frontend:
 * create form fields + validation, and the provider page config
 * summary. The KV locations live on the provider's mappings. */
export const Vault: SecretProviderKindModule = {
  description:
    "The connection to a HashiCorp Vault or OpenBao KV v2 secrets engine, authenticated with a token. Mappings configure which KV paths serve which environments.",
  credential: {
    inline: "Token / Secret ID",
    inlinePlaceholder: "Vault token (or AppRole secret id)",
    file: "Token / Secret ID File Path",
    filePlaceholder:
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
  Info: ({ provider }) => (
    <>
      <InfoRow label="Vault Address">{provider.endpoint}</InfoRow>
      {provider.credential_id && (
        <InfoRow label="AppRole Role ID">{provider.credential_id}</InfoRow>
      )}
      <CredentialInfo
        provider={provider}
        fileLabel={
          provider.credential_id ? "Secret ID File" : "Token File"
        }
      />
    </>
  ),
};
