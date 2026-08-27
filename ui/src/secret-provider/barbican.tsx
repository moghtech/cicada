import { TextInput } from "@mantine/core";
import { Types } from "cicada_client";
import { CopyText } from "mogh_ui";
import { InfoRow } from "@/encryption-key";
import type { SecretProviderKindModule } from ".";

/** Everything OpenStack Key Manager (Barbican) specific in the
 * frontend: create form fields + validation, and the provider page
 * config summary. */
export const Barbican: SecretProviderKindModule = {
  description:
    "Resolves names from secrets in an OpenStack Key Manager (Barbican), authenticated against Keystone with an application credential.",
  validate: {
    endpoint: (endpoint) =>
      endpoint?.trim() ? null : "Endpoint is required for Barbican providers",
    auth_endpoint: (auth_endpoint) =>
      auth_endpoint?.trim()
        ? null
        : "Keystone endpoint is required for Barbican providers",
    credential_id: (credential_id) =>
      credential_id?.trim()
        ? null
        : "Application credential ID is required for Barbican providers",
    token_path: (token_path) =>
      token_path?.trim()
        ? null
        : "Credential secret file path is required for Barbican providers",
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
        label="Keystone Endpoint"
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
        {...form.getInputProps("token_path")}
        withAsterisk
        label="Credential Secret File Path"
        placeholder="Path to application credential secret file on the Core host"
        key={form.key("token_path")}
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
        <InfoRow label="Keystone Endpoint">{provider.auth_endpoint}</InfoRow>
      )}
      {provider.credential_id && (
        <InfoRow label="App Credential ID">
          <CopyText content={provider.credential_id} />
        </InfoRow>
      )}
      <InfoRow label="Credential Secret File">{provider.token_path}</InfoRow>
      {(provider.path ||
        provider.mode === Types.SecretProviderMode.Map) && (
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
