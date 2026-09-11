import { PasswordInput, TextInput } from "@mantine/core";
import { type KeyProviderKindModule } from ".";

/** Everything OpenStack Key Manager (Barbican) specific in the
 * frontend: create form fields + validation, and the provider
 * page config labels. */
export const Barbican: KeyProviderKindModule = {
  description:
    "The connection to an OpenStack Key Manager (Barbican), authenticated against Keystone with an application credential. Keys created on it are stored as Key Manager secrets.",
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
    credential: (credential, values) =>
      values.credential_source === "Database" && !credential
        ? "Application credential secret is required"
        : null,
    token_path: (token_path, values) =>
      values.credential_source === "File" && !token_path?.trim()
        ? "Credential secret file path is required"
        : null,
  },
  secretFields: ["credential"],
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
  CredentialFields: ({ form, credentialSource }) =>
    credentialSource === "Database" ? (
      <PasswordInput
        {...form.getInputProps("credential")}
        withAsterisk
        label="Application Credential Secret"
        placeholder="The Keystone application credential secret"
        key={form.key("credential")}
      />
    ) : (
      <TextInput
        {...form.getInputProps("token_path")}
        withAsterisk
        label="Credential Secret File Path"
        placeholder="Path to application credential secret file on the Core host"
        key={form.key("token_path")}
      />
    ),
  labels: {
    endpoint: "Key Manager Endpoint",
    endpointPlaceholder: "https://keymanager.example.com:9311",
    endpointDescription: "The OpenStack Key Manager (Barbican) endpoint.",
    authEndpoint: {
      label: "Keystone Auth Endpoint",
      placeholder: "https://keystone.example.com:5000",
      description:
        "The Keystone identity endpoint the application credential authenticates against.",
    },
    credentialId: {
      label: "Application Credential ID",
      placeholder: "The Keystone application credential id (UUID)",
      description: "Required for Barbican providers.",
    },
    credential: "Application Credential Secret",
    credentialPlaceholder: "The Keystone application credential secret",
    tokenPath: "Credential Secret File Path",
    tokenPathPlaceholder:
      "Path to application credential secret file on the Core host",
  },
};
