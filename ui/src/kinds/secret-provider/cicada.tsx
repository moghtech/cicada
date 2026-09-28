import { TextInput } from "@mantine/core";
import { Types } from "cicada_client";
import { type SecretProviderKindModule } from ".";
import { apiKeyIdError, CICADA_AUTH, cicadaEndpointError } from "@/lib/cicada";

/** Everything Cicada (another Cicada Core) specific in the
 * frontend: create form fields + validation. The provider
 * authenticates as a remote user in one of two auth modes (the
 * create form's Auth select, see [CICADA_AUTH]); each mapping names
 * one remote environment whose full resolved view it serves. */
export const Cicada: SecretProviderKindModule = {
  description:
    "The connection to another Cicada Core, authenticated as a remote user with an API key or a signing key. Each mapping names a remote environment, whose full resolved secrets (its ancestors', its own and its mappings' values) serve the local one.",
  labels: {
    endpoint: "Cicada Core Address",
    endpointPlaceholder: "https://cicada.example.com",
    endpointDescription:
      "The remote Core's address. https is strongly recommended: over http the secret values travel unencrypted.",
    ...CICADA_AUTH.labels.ApiKey,
  },
  auth: CICADA_AUTH,
  modes: [Types.SecretMappingMode.Map],
  validate: {
    endpoint: (endpoint) => cicadaEndpointError(endpoint),
    // The credential itself is checked by the create form (its own
    // `credential` validator would override one here).
    credential_id: (credential_id, values) =>
      values.auth_mode === "SigningKey" ? null : apiKeyIdError(credential_id),
  },
  Fields: ({ form }) => (
    <TextInput
      {...form.getInputProps("endpoint")}
      withAsterisk
      label="Cicada Core Address"
      placeholder="https://cicada.example.com"
      key={form.key("endpoint")}
    />
  ),
};
