import { TextInput } from "@mantine/core";
import { Types } from "cicada_client";
import { InfoRow } from "@/encryption-key";
import type { SecretProviderKindModule } from ".";

/** Everything HashiCorp Vault / OpenBao specific in the frontend:
 * create form fields + validation, and the provider page config
 * summary. */
export const Vault: SecretProviderKindModule = {
  description:
    "Resolves names from a HashiCorp Vault or OpenBao KV v2 secrets engine, authenticated with a token file on the Core host.",
  validate: {
    endpoint: (endpoint) =>
      endpoint?.trim() ? null : "Endpoint is required for Vault providers",
    token_path: (token_path) =>
      token_path?.trim()
        ? null
        : "Token file path is required for Vault providers",
    path: (path, values) => {
      const trimmed = path?.trim().replace(/^\/+|\/+$/g, "") ?? "";
      if (!trimmed) return "KV path is required for Vault providers";
      if (
        values.mode === Types.SecretProviderMode.Map &&
        !trimmed.includes("/")
      ) {
        return "Map mode needs the full location of the map secret (mount/sub/path)";
      }
      return null;
    },
  },
  Fields: ({ form, mode }) => (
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
      <TextInput
        {...form.getInputProps("token_path")}
        withAsterisk
        label="Token / Secret ID File Path"
        placeholder="Path to Vault token (or AppRole secret id) file on the Core host"
        key={form.key("token_path")}
      />
      <TextInput
        {...form.getInputProps("path")}
        withAsterisk
        label="KV Path"
        placeholder={
          mode === Types.SecretProviderMode.Map
            ? "mount/path/to/map-secret"
            : "mount/path/to/folder"
        }
        description={
          mode === Types.SecretProviderMode.Map
            ? "The KV v2 secret holding the name -> value map"
            : "Each name is read at this location: path/{name}"
        }
        key={form.key("path")}
      />
      {mode === Types.SecretProviderMode.Path && (
        <TextInput
          {...form.getInputProps("field")}
          label="Field (Optional)"
          placeholder="value"
          description="The key within each fetched KV secret holding the value"
          key={form.key("field")}
        />
      )}
    </>
  ),
  Info: ({ provider }) => (
    <>
      <InfoRow label="Vault Address">{provider.endpoint}</InfoRow>
      {provider.credential_id && (
        <InfoRow label="AppRole Role ID">{provider.credential_id}</InfoRow>
      )}
      <InfoRow label={provider.credential_id ? "Secret ID File" : "Token File"}>
        {provider.token_path}
      </InfoRow>
      <InfoRow label="KV Path">{provider.path}</InfoRow>
      {provider.mode === Types.SecretProviderMode.Path && (
        <InfoRow label="Field">{provider.field || "value"}</InfoRow>
      )}
    </>
  ),
};
