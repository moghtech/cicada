import { TextInput } from "@mantine/core";
import { CopyText } from "mogh_ui";
import { InfoRow } from "@/components/info-row";
import { CredentialInfo, type SecretProviderKindModule } from ".";

/** Everything OpenStack Key Manager (Barbican) specific in the
 * frontend: create form fields + validation, and the provider page
 * config summary. The remote secret names / prefixes live on the
 * provider's mappings. */
export const Barbican: SecretProviderKindModule = {
  description:
    "The connection to an OpenStack Key Manager (Barbican), authenticated against Keystone with an application credential. Mappings configure which remote secrets serve which environments.",
  credential: {
    inline: "Application Credential Secret",
    inlinePlaceholder: "The Keystone application credential secret",
    file: "Credential Secret File Path",
    filePlaceholder:
      "Path to application credential secret file on the Core host",
  },
  validate: {
    endpoint: (endpoint) =>
      endpoint?.trim() ? null : "Endpoint is required for Barbican providers",
    auth_endpoint: (auth_endpoint) =>
      auth_endpoint?.trim()
        ? null
        : "Keystone auth endpoint is required for Barbican providers",
    credential_id: (credential_id) =>
      credential_id?.trim()
        ? null
        : "Application credential ID is required for Barbican providers",
  },
  Fields: ({ form }) => (
    <>
      <TextInput
        {...form.getInputProps("endpoint")}
        withAsterisk
        label="Key Manager Endpoint"
        placeholder="https://keymanager.example.com:9311"
        key={form.key("endpoint")}
      />
      <TextInput
        {...form.getInputProps("auth_endpoint")}
        withAsterisk
        label="Keystone Auth Endpoint"
        placeholder="https://keystone.example.com:5000"
        key={form.key("auth_endpoint")}
      />
      <TextInput
        {...form.getInputProps("credential_id")}
        withAsterisk
        label="Application Credential ID"
        placeholder="The Keystone application credential id (UUID)"
        key={form.key("credential_id")}
      />
    </>
  ),
  Info: ({ provider }) => (
    <>
      <InfoRow label="Key Manager Endpoint">{provider.endpoint}</InfoRow>
      {provider.auth_endpoint && (
        <InfoRow label="Keystone Auth Endpoint">
          {provider.auth_endpoint}
        </InfoRow>
      )}
      {provider.credential_id && (
        <InfoRow label="App Credential ID">
          <CopyText content={provider.credential_id} />
        </InfoRow>
      )}
      <CredentialInfo provider={provider} fileLabel="Credential Secret File" />
    </>
  ),
};
