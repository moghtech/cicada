import { TextInput } from "@mantine/core";
import { Types } from "cicada_client";
import { CopyText } from "mogh_ui";
import { InfoRow } from "@/encryption-key";
import { CredentialInfo, type SecretProviderKindModule } from ".";

/** Everything OpenStack Key Manager (Barbican) specific in the
 * frontend: create form fields + validation, and the provider page
 * config summary. */
export const Barbican: SecretProviderKindModule = {
  description:
    "Resolves names from secrets in an OpenStack Key Manager (Barbican), authenticated against Keystone with an application credential.",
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
    path: (path, values) =>
      values.mode === Types.SecretProviderMode.Map && !path?.trim()
        ? "Map mode needs the name of the secret holding the map"
        : null,
  },
  Fields: ({ form, mode }) => (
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
      <TextInput
        {...form.getInputProps("path")}
        withAsterisk={mode === Types.SecretProviderMode.Map}
        label={
          mode === Types.SecretProviderMode.Map
            ? "Map Secret Name"
            : "Name Prefix (Optional)"
        }
        placeholder={
          mode === Types.SecretProviderMode.Map
            ? "The secret holding the name -> value map"
            : "Prefix prepended to each name, eg. cicada/"
        }
        key={form.key("path")}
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
      {(provider.path || provider.mode === Types.SecretProviderMode.Map) && (
        <InfoRow
          label={
            provider.mode === Types.SecretProviderMode.Map
              ? "Map Secret Name"
              : "Name Prefix"
          }
        >
          {provider.path}
        </InfoRow>
      )}
    </>
  ),
};
