import { PasswordInput, Text, Textarea, TextInput } from "@mantine/core";
import { type UseFormReturnType } from "@mantine/form";
import { useState } from "react";
import { type CreateKeyProviderValues, type KeyProviderKindModule } from ".";
import { endpointUserinfoError } from "@/lib/endpoint-reentry";
import { type ProviderKindLabels } from "@/lib/kind-modules";
import {
  OVH_CERTIFICATE_HIDDEN,
  OVH_TOKEN_ENDPOINT_DEFAULT,
  OVH_TOKEN_ENDPOINT_NEEDS_CLIENT_ID,
} from "@/lib/ovh-kms";

/** The service account client id input (optional: a bearer token or
 * an mTLS certificate without). */
const CLIENT_ID = {
  label: "Service Account Client ID",
  placeholder: "The OAuth2 client id of an OVHcloud service account",
  description:
    "Optional. When set, the credential is the service account's client secret, which Core exchanges at the token endpoint for hourly access tokens; an mTLS certificate cannot be combined with it. Empty: a bearer token (Personal Access Token or service account access token), or an mTLS certificate.",
};

/** The token endpoint input (optional, with a client id). */
export const OVH_TOKEN_ENDPOINT = {
  label: "Token Endpoint",
  placeholder: OVH_TOKEN_ENDPOINT_DEFAULT,
  description: `Optional, with a service account client id: the OAuth2 token endpoint Core exchanges the client secret at. Empty: ${OVH_TOKEN_ENDPOINT_DEFAULT} (the EU region; https://ca.ovh.com/auth/oauth2/token and https://us.ovhcloud.com/auth/oauth2/token for the others).`,
};

const BEARER_LABELS: ProviderKindLabels = {
  endpoint: "KMS Rest Endpoint",
  endpointPlaceholder: "https://eu-west-rbx.okms.ovh.net",
  endpointDescription: "The OVHcloud KMS REST endpoint of the domain.",
  credentialId: CLIENT_ID,
  credential: "Bearer Token",
  credentialPlaceholder:
    "Personal Access Token or service account access token",
  tokenPath: "Token File Path",
  tokenPathPlaceholder: "Path to bearer token file on the Core host",
};

/** The labels while a service account client id is set: the
 * credential is the client secret. */
const CLIENT_SECRET_LABELS: ProviderKindLabels = {
  ...BEARER_LABELS,
  credential: "Client Secret",
  credentialPlaceholder: "The service account's client secret",
  tokenPath: "Client Secret File Path",
  tokenPathPlaceholder: "Path to the client secret file on the Core host",
};

/** The OVH KMS labels for a provider with (`clientId` set) or
 * without a service account client id: the credential is then its
 * client secret, else a bearer token (or an mTLS certificate). */
export function ovhKmsLabels(
  clientId: string | null | undefined,
): ProviderKindLabels {
  return clientId?.trim() ? CLIENT_SECRET_LABELS : BEARER_LABELS;
}

/** Whether the values name a service account client id. */
const withClientId = (values: CreateKeyProviderValues) =>
  !!values.credential_id?.trim();

/** The fields whose rules follow the client id. */
const CLIENT_ID_RULED = [
  "auth_endpoint",
  "credential",
  "certificate",
  "token_path",
  "certificate_path",
] as const;

/** The credential inputs, by the credential source and whether a
 * client id is set (the form is uncontrolled: the client id is
 * watched so the labels and the certificate inputs follow it). */
function CredentialFields({
  form,
  credentialSource,
}: {
  form: UseFormReturnType<CreateKeyProviderValues>;
  credentialSource: "Database" | "File";
}) {
  const [clientId, setClientId] = useState(form.getValues().credential_id);
  form.watch("credential_id", ({ value }) => setClientId(value));
  const labels = ovhKmsLabels(clientId);
  const serviceAccount = !!clientId?.trim();
  const certificateNote = serviceAccount && (
    <Text size="sm" c="dimmed">
      {OVH_CERTIFICATE_HIDDEN}
    </Text>
  );
  return credentialSource === "Database" ? (
    <>
      <PasswordInput
        {...form.getInputProps("credential")}
        withAsterisk={serviceAccount}
        label={labels.credential}
        placeholder={labels.credentialPlaceholder}
        key={form.key("credential")}
      />
      {certificateNote || (
        <>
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
      )}
    </>
  ) : (
    <>
      <TextInput
        {...form.getInputProps("token_path")}
        withAsterisk={serviceAccount}
        label={labels.tokenPath}
        placeholder={labels.tokenPathPlaceholder}
        key={form.key("token_path")}
      />
      {certificateNote || (
        <>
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
      )}
    </>
  );
}

/** Everything OVHcloud KMS specific in the frontend: create form
 * fields + validation, and the provider page config labels. The
 * service key wrapping each master key lives on the encryption
 * key. The provider authenticates with a bearer token, an mTLS
 * access certificate, or (with a client id) a service account's
 * client secret, exchanged for hourly access tokens; it has no
 * workload identity. */
export const OvhKms: KeyProviderKindModule = {
  description:
    "The connection to an OVHcloud KMS domain, authenticated with a bearer token, an mTLS access certificate or a service account (its client id and secret, exchanged for hourly access tokens). Keys created on it are generated and wrapped inside the KMS.",
  validate: {
    endpoint: (endpoint) =>
      endpoint?.trim()
        ? endpointUserinfoError(endpoint)
        : "Endpoint is required for OVH KMS providers",
    kms_id: (kms_id) =>
      kms_id?.trim() ? null : "KMS ID is required for OVH KMS providers",
    // The token endpoint belongs to a service account login.
    auth_endpoint: (auth_endpoint, values) =>
      !auth_endpoint?.trim()
        ? null
        : withClientId(values)
          ? endpointUserinfoError(auth_endpoint)
          : OVH_TOKEN_ENDPOINT_NEEDS_CLIENT_ID,
    // With a client id the client secret is the credential (the
    // certificate inputs hide, and are never sent).
    credential: (credential, values) =>
      values.credential_source !== "Database" || credential
        ? null
        : withClientId(values)
          ? "Client secret is required with a service account client id"
          : values.certificate?.trim()
            ? null
            : "One of bearer token / certificate is required",
    certificate: (certificate, values) =>
      values.credential_source === "Database" &&
      !withClientId(values) &&
      !certificate?.trim() &&
      !values.credential
        ? "One of bearer token / certificate is required"
        : null,
    certificate_key: (certificate_key, values) =>
      values.credential_source === "Database" &&
      !withClientId(values) &&
      certificate_key?.trim() &&
      !values.certificate?.trim()
        ? "Certificate key requires a certificate"
        : null,
    token_path: (token_path, values) =>
      values.credential_source !== "File" || token_path?.trim()
        ? null
        : withClientId(values)
          ? "Client secret file path is required with a service account client id"
          : values.certificate_path?.trim()
            ? null
            : "One of token path / certificate path is required",
    certificate_path: (certificate_path, values) =>
      values.credential_source === "File" &&
      !withClientId(values) &&
      !certificate_path?.trim() &&
      !values.token_path?.trim()
        ? "One of token path / certificate path is required"
        : null,
    certificate_key_path: (certificate_key_path, values) =>
      values.credential_source === "File" &&
      !withClientId(values) &&
      certificate_key_path?.trim() &&
      !values.certificate_path?.trim()
        ? "Certificate key requires a certificate path"
        : null,
  },
  Fields: ({ form }) => {
    const clientId = form.getInputProps("credential_id");
    return (
      <>
        <TextInput
          {...form.getInputProps("endpoint")}
          withAsterisk
          label={BEARER_LABELS.endpoint}
          placeholder={BEARER_LABELS.endpointPlaceholder}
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
          {...clientId}
          onChange={(event) => {
            clientId.onChange(event);
            // The rules of the token endpoint and the credential
            // parts follow the client id: a filled one shows its
            // error under the new rule, an empty one none yet.
            for (const field of CLIENT_ID_RULED) {
              if (form.getValues()[field]) form.validateField(field);
              else form.clearFieldError(field);
            }
          }}
          label={`${CLIENT_ID.label} (Optional)`}
          placeholder={CLIENT_ID.placeholder}
          description={CLIENT_ID.description}
          key={form.key("credential_id")}
        />
        <TextInput
          {...form.getInputProps("auth_endpoint")}
          label={`${OVH_TOKEN_ENDPOINT.label} (Optional)`}
          placeholder={OVH_TOKEN_ENDPOINT.placeholder}
          description={OVH_TOKEN_ENDPOINT.description}
          key={form.key("auth_endpoint")}
        />
      </>
    );
  },
  CredentialFields,
  labels: BEARER_LABELS,
};
