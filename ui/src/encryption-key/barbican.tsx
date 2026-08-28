import { PasswordInput, TextInput } from "@mantine/core";
import { CopyText } from "mogh_ui";
import { InfoRow } from ".";
import type { EncryptionKeyKindModule } from ".";

/** Everything OpenStack Key Manager (Barbican) specific in the
 * frontend: create form fields + validation, and the key page
 * config summary. */
export const Barbican: EncryptionKeyKindModule = {
  description:
    "Stored as a secret in an OpenStack Key Manager (Barbican), fetched through the Key Manager automatically on startup.",
  initialValues: {
    endpoint: "",
    auth_endpoint: "",
    kms_id: "",
    token_path: "",
    credential: "",
  },
  validate: {
    endpoint: (endpoint) =>
      endpoint?.trim() ? null : "Endpoint is required for Barbican keys",
    auth_endpoint: (auth_endpoint) =>
      auth_endpoint?.trim()
        ? null
        : "Keystone auth endpoint is required for Barbican keys",
    kms_id: (kms_id) =>
      kms_id?.trim()
        ? null
        : "Application credential ID is required for Barbican keys",
    credential: (credential, values) =>
      values.credential_source === "Database" && !credential
        ? "Application credential secret is required for Barbican keys"
        : null,
    token_path: (token_path, values) =>
      values.credential_source === "File" && !token_path?.trim()
        ? "Credential secret file path is required for Barbican keys"
        : null,
  },
  secretFields: ["credential"],
  // The create response returns the raw key once, worth saving as a
  // disaster recovery backup in case Key Manager access is ever lost.
  showCreatedKey: true,
  initializable: true,
  Fields: ({ form, credentialSource, credentialSelect }) => (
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
        {...form.getInputProps("kms_id")}
        withAsterisk
        label="Application Credential ID"
        placeholder="The Keystone application credential id (UUID)"
        key={form.key("kms_id")}
      />
      {credentialSelect}
      {credentialSource === "Database" ? (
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
      )}
    </>
  ),
  Info: ({ encryptionKey }) => (
    <>
      {encryptionKey.endpoint && (
        <InfoRow label="Key Manager Endpoint">
          {encryptionKey.endpoint}
        </InfoRow>
      )}
      {encryptionKey.auth_endpoint && (
        <InfoRow label="Keystone Auth Endpoint">
          {encryptionKey.auth_endpoint}
        </InfoRow>
      )}
      {encryptionKey.kms_id && (
        <InfoRow label="App Credential ID">
          <CopyText content={encryptionKey.kms_id} />
        </InfoRow>
      )}
      {encryptionKey.token_path && (
        <InfoRow label="Credential Secret File">
          {encryptionKey.token_path}
        </InfoRow>
      )}
    </>
  ),
};
