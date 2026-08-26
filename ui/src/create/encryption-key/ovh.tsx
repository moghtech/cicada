import { Stack, Text, TextInput } from "@mantine/core";
import type { EncryptionKeyKindModule } from ".";

/** Everything OVHcloud KMS specific in the frontend: create form
 * fields + validation, and the key page config summary. */
export const OvhKms: EncryptionKeyKindModule = {
  initialValues: {
    endpoint: "",
    kms_id: "",
    key_id: "",
    token_path: "",
    certificate_path: "",
    certificate_key_path: "",
  },
  validate: {
    endpoint: (endpoint) =>
      endpoint.trim() ? null : "Endpoint is required for OvhKms keys",
    kms_id: (kms_id) =>
      kms_id.trim() ? null : "KMS ID is required for OvhKms keys",
    key_id: (key_id) =>
      key_id.trim() ? null : "Service key ID is required for OvhKms keys",
    token_path: (token_path, values) =>
      !token_path.trim() && !values.certificate_path.trim()
        ? "One of token path / certificate path is required"
        : null,
    certificate_path: (certificate_path, values) =>
      !certificate_path.trim() && !values.token_path.trim()
        ? "One of token path / certificate path is required"
        : null,
    certificate_key_path: (certificate_key_path, values) =>
      certificate_key_path.trim() && !values.certificate_path.trim()
        ? "Certificate key requires a certificate path"
        : null,
  },
  // The create response returns the raw key once, worth saving as a
  // disaster recovery backup in case KMS access is ever lost.
  showCreatedKey: true,
  // The key is generated inside the KMS (datakey flow), so a
  // pre-existing key cannot be used.
  hideKeyInput: true,
  Fields: ({ form }) => (
    <>
      <TextInput
        {...form.getInputProps("endpoint")}
        withAsterisk
        label="KMS Rest Endpoint"
        placeholder="https://eu-west-rbx.okms.ovh.net"
        key={form.key("endpoint")}
      />
      <TextInput
        {...form.getInputProps("kms_id")}
        withAsterisk
        label="KMS ID"
        placeholder="The KMS (okms) domain id (UUID)"
        key={form.key("kms_id")}
      />
      <TextInput
        {...form.getInputProps("key_id")}
        withAsterisk
        label="Service Key ID"
        placeholder="The service key id (UUID) wrapping the key"
        key={form.key("key_id")}
      />
      <TextInput
        {...form.getInputProps("token_path")}
        label="Token File Path"
        placeholder="Path to bearer token file on the Core host"
        key={form.key("token_path")}
      />
      <TextInput
        {...form.getInputProps("certificate_path")}
        label="Certificate File Path"
        placeholder="Path to certificate PEM on the Core host"
        key={form.key("certificate_path")}
      />
      <TextInput
        {...form.getInputProps("certificate_key_path")}
        label="Certificate Key File Path"
        placeholder="Path to private key PEM, if not combined into certificate"
        key={form.key("certificate_key_path")}
      />
    </>
  ),
  Info: ({ encryptionKey }) => (
    <Stack gap={4}>
      {encryptionKey.endpoint && (
        <Text c="dimmed">KMS endpoint: {encryptionKey.endpoint}</Text>
      )}
      {encryptionKey.kms_id && (
        <Text c="dimmed">KMS id: {encryptionKey.kms_id}</Text>
      )}
      {encryptionKey.key_id && (
        <Text c="dimmed">Service key id: {encryptionKey.key_id}</Text>
      )}
      {encryptionKey.token_path && (
        <Text c="dimmed">Token file path: {encryptionKey.token_path}</Text>
      )}
      {encryptionKey.certificate_path && (
        <Text c="dimmed">
          Certificate file path: {encryptionKey.certificate_path}
        </Text>
      )}
      {encryptionKey.certificate_key_path && (
        <Text c="dimmed">
          Certificate key file path: {encryptionKey.certificate_key_path}
        </Text>
      )}
    </Stack>
  ),
};
