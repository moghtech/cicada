import { PasswordInput, TextInput } from "@mantine/core";
import { type KeyProviderKindModule } from ".";
import {
  apiKeyIdError,
  CICADA_AUTH,
  cicadaCredentialError,
  cicadaEndpointError,
} from "@/lib/cicada";

/** Everything Cicada (another Cicada Core as the KMS) specific in
 * the frontend: create form fields + validation, and the provider
 * page config labels. The provider authenticates as a remote user
 * in one of two auth modes (the create form's Auth select, see
 * [CICADA_AUTH]); the remote encryption key wrapping each master
 * key lives on the encryption key. */
export const Cicada: KeyProviderKindModule = {
  description:
    "The connection to another Cicada Core acting as the KMS through its WrapKey / UnwrapKey api, authenticated as a remote user with an API key or a signing key. Keys created on it are wrapped under a remote encryption key flagged KMS there; only the wrapped blob is stored.",
  validate: {
    endpoint: (endpoint) => cicadaEndpointError(endpoint),
    credential_id: (credential_id, values) =>
      values.auth_mode === "SigningKey" ? null : apiKeyIdError(credential_id),
    credential: (credential, values) =>
      values.credential_source === "Database"
        ? !credential
          ? "Credential is required"
          : cicadaCredentialError(credential, values.auth_mode ?? "ApiKey")
        : null,
    token_path: (token_path, values) =>
      values.credential_source === "File" && !token_path?.trim()
        ? "Credential file path is required"
        : null,
  },
  secretFields: ["credential"],
  Fields: ({ form }) => (
    <TextInput
      {...form.getInputProps("endpoint")}
      withAsterisk
      label="Cicada Core Address"
      placeholder="https://cicada.example.com"
      key={form.key("endpoint")}
    />
  ),
  CredentialFields: ({ form, credentialSource, authMode }) => {
    const labels = CICADA_AUTH.labels[authMode];
    return credentialSource === "Database" ? (
      <PasswordInput
        {...form.getInputProps("credential")}
        withAsterisk
        label={labels.credential}
        placeholder={labels.credentialPlaceholder}
        key={form.key("credential")}
      />
    ) : (
      <TextInput
        {...form.getInputProps("token_path")}
        withAsterisk
        label={labels.tokenPath}
        placeholder={labels.tokenPathPlaceholder}
        key={form.key("token_path")}
      />
    );
  },
  labels: {
    endpoint: "Cicada Core Address",
    endpointPlaceholder: "https://cicada.example.com",
    endpointDescription:
      "The remote Core's address. https is strongly recommended: over http the key material travels unencrypted on every wrap and unwrap.",
    ...CICADA_AUTH.labels.ApiKey,
  },
  auth: CICADA_AUTH,
};
