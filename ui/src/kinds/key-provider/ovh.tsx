import { PasswordInput, Textarea, TextInput } from "@mantine/core";
import { type KeyProviderKindModule } from ".";
import { endpointUserinfoError } from "@/lib/endpoint-reentry";

/** Everything OVHcloud KMS specific in the frontend: create form
 * fields + validation, and the provider page config labels. The
 * service key wrapping each master key lives on the encryption
 * key. */
export const OvhKms: KeyProviderKindModule = {
  description:
    "The connection to an OVHcloud KMS domain, authenticated with a bearer token or an mTLS access certificate. Keys created on it are generated and wrapped inside the KMS.",
  validate: {
    endpoint: (endpoint) =>
      endpoint?.trim()
        ? endpointUserinfoError(endpoint)
        : "Endpoint is required for OVH KMS providers",
    kms_id: (kms_id) =>
      kms_id?.trim() ? null : "KMS ID is required for OVH KMS providers",
    credential: (credential, values) =>
      values.credential_source === "Database" &&
      !credential &&
      !values.certificate?.trim()
        ? "One of bearer token / certificate is required"
        : null,
    certificate: (certificate, values) =>
      values.credential_source === "Database" &&
      !certificate?.trim() &&
      !values.credential
        ? "One of bearer token / certificate is required"
        : null,
    certificate_key: (certificate_key, values) =>
      values.credential_source === "Database" &&
      certificate_key?.trim() &&
      !values.certificate?.trim()
        ? "Certificate key requires a certificate"
        : null,
    token_path: (token_path, values) =>
      values.credential_source === "File" &&
      !token_path?.trim() &&
      !values.certificate_path?.trim()
        ? "One of token path / certificate path is required"
        : null,
    certificate_path: (certificate_path, values) =>
      values.credential_source === "File" &&
      !certificate_path?.trim() &&
      !values.token_path?.trim()
        ? "One of token path / certificate path is required"
        : null,
    certificate_key_path: (certificate_key_path, values) =>
      values.credential_source === "File" &&
      certificate_key_path?.trim() &&
      !values.certificate_path?.trim()
        ? "Certificate key requires a certificate path"
        : null,
  },
  secretFields: ["credential", "certificate", "certificate_key"],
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
    </>
  ),
  CredentialFields: ({ form, credentialSource }) =>
    credentialSource === "Database" ? (
      <>
        <PasswordInput
          {...form.getInputProps("credential")}
          label="Bearer Token"
          placeholder="Personal Access Token or service account access token"
          key={form.key("credential")}
        />
        <Textarea
          {...form.getInputProps("certificate")}
          label="mTLS Certificate (PEM)"
          placeholder="-----BEGIN CERTIFICATE----- (may include the private key)"
          autosize
          minRows={2}
          maxRows={6}
          key={form.key("certificate")}
        />
        <Textarea
          {...form.getInputProps("certificate_key")}
          label="mTLS Certificate Key (PEM)"
          placeholder="-----BEGIN PRIVATE KEY----- (if not combined into the certificate)"
          autosize
          minRows={2}
          maxRows={6}
          key={form.key("certificate_key")}
        />
      </>
    ) : (
      <>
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
  labels: {
    endpoint: "KMS Rest Endpoint",
    endpointPlaceholder: "https://eu-west-rbx.okms.ovh.net",
    endpointDescription: "The OVHcloud KMS REST endpoint of the domain.",
    credential: "Bearer Token",
    credentialPlaceholder:
      "Personal Access Token or service account access token",
    tokenPath: "Token File Path",
    tokenPathPlaceholder: "Path to bearer token file on the Core host",
  },
};
