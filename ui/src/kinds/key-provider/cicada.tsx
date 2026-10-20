import { PasswordInput, TextInput } from "@mantine/core";
import { type CreateKeyProviderValues, type KeyProviderKindModule } from ".";
import { apiKeyIdError, cicadaEndpointError } from "@/lib/cicada";
import { credentialValidators, identityValidators } from "@/lib/kind-modules";
import {
  CICADA_AUTH,
  CICADA_IDENTITY,
  CicadaAddressField,
} from "@/kinds/shared/connections";

/** Everything Cicada (another Cicada Core as the KMS) specific in
 * the frontend: create form fields + validation, and the provider
 * page config labels. The provider authenticates as a remote user
 * in one of two auth modes (the create form's Auth select, see
 * [CICADA_AUTH]) or with a workload identity ([CICADA_IDENTITY]);
 * the remote encryption key wrapping each master key lives on the
 * encryption key. */
export const Cicada: KeyProviderKindModule = {
  description:
    "The connection to another Cicada Core acting as the KMS through its WrapKey / UnwrapKey api, authenticated as a remote user with an API key, a signing key or a workload identity. Keys created on it are wrapped under a remote encryption key flagged KMS there; only the wrapped blob is stored.",
  validate: {
    endpoint: (endpoint) => cicadaEndpointError(endpoint),
    // The api key: in api key mode, with a credential to go with it.
    credential_id: (credential_id, values) =>
      values.auth_mode === "SigningKey" ||
      values.credential_source === "Identity"
        ? null
        : apiKeyIdError(credential_id),
    ...credentialValidators<CreateKeyProviderValues>(() => CICADA_AUTH),
    ...identityValidators(CICADA_IDENTITY),
  },
  Fields: CicadaAddressField,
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
  identity: CICADA_IDENTITY,
};
