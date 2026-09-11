import { PasswordInput, TextInput } from "@mantine/core";
import type { UseFormReturnType } from "@mantine/form";
import type { CredentialSource, ProviderKindLabels } from "@/lib/kind-modules";

/** The Bitwarden label set: the identity address override, the
 * API key client id and the master password all apply, so the
 * shared inputs below always render them. */
export type BitwardenLabels = ProviderKindLabels & {
  authEndpoint: NonNullable<ProviderKindLabels["authEndpoint"]>;
  credentialId: NonNullable<ProviderKindLabels["credentialId"]>;
  password: NonNullable<ProviderKindLabels["password"]>;
};

/** The Bitwarden / Vaultwarden connection strings, shared by the
 * secret provider and key provider kind modules (create form
 * fields and provider page labels alike): the same account is
 * described the same way everywhere. */
export const BITWARDEN_LABELS: BitwardenLabels = {
  endpoint: "Server Address",
  endpointPlaceholder: "https://vw.example.com",
  endpointDescription:
    "The Vaultwarden address, or https://vault.bitwarden.com / https://vault.bitwarden.eu for Bitwarden cloud. Core appends /api and /identity.",
  authEndpoint: {
    label: "Identity Address",
    placeholder: "https://identity.bitwarden.com",
    description:
      "Optional. The identity server base address when it differs from {server address}/identity. Empty: the server address.",
  },
  credentialId: {
    label: "API Key Client ID",
    placeholder: "user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
    description:
      "The account's personal API key client id (user.<uuid>), from Settings -> Security -> Keys in the web vault. Required.",
  },
  credential: "API Key Client Secret",
  credentialPlaceholder: "The personal API key client secret",
  password: {
    label: "Master Password",
    placeholder: "The account master password",
  },
  tokenPath: "Credential File Path",
  tokenPathPlaceholder:
    "Path to JSON file holding client_secret and password on the Core host",
};

/** The master password input's help text (both parts are stored
 * together). */
const BITWARDEN_PASSWORD_DESCRIPTION =
  "Stored encrypted with the client secret: the vault is end to end encrypted, so the API key alone cannot read it";

/** The credential file's expected content. */
export const BITWARDEN_TOKEN_PATH_DESCRIPTION =
  'A JSON document with both parts: {"client_secret": "...", "password": "..."}';

/** Validators for the shared connection inputs: the server address
 * and the API key client id. They read only their own value, so
 * they slot into either provider create form's validator map. */
export const BITWARDEN_CONNECTION_VALIDATORS: Record<
  string,
  (value: string) => string | null
> = {
  endpoint: (endpoint) =>
    endpoint?.trim()
      ? null
      : "Server address is required for Bitwarden providers",
  credential_id: (credential_id) =>
    credential_id?.trim()
      ? null
      : "API key client id is required for Bitwarden providers",
};

/** The Password Manager's master password is required while the
 * credential is stored inline (Database source): the File source
 * reads both parts from the credential file instead. */
export function bitwardenPasswordValidator(
  password: string,
  values: { credential_source: CredentialSource },
): string | null {
  return values.credential_source === "Database" && !password
    ? "Master password is required for Bitwarden providers"
    : null;
}

/** The create form values the shared connection inputs bind to:
 * both provider create forms (secret provider, key provider)
 * carry them as strings. */
type ConnectionValues = {
  endpoint: string;
  auth_endpoint: string;
  credential_id: string;
};

/** The connection inputs both Bitwarden kind modules render below
 * the kind selector: the server address, the optional identity
 * address override and the API key client id. */
export function BitwardenConnectionFields<V extends ConnectionValues>({
  form,
  labels,
}: {
  form: UseFormReturnType<V>;
  labels: BitwardenLabels;
}) {
  return (
    <>
      <TextInput
        {...form.getInputProps("endpoint")}
        withAsterisk
        label={labels.endpoint}
        placeholder={labels.endpointPlaceholder}
        description={labels.endpointDescription}
        key={form.key("endpoint")}
      />
      <TextInput
        {...form.getInputProps("auth_endpoint")}
        label={`${labels.authEndpoint.label} (Optional)`}
        placeholder={labels.authEndpoint.placeholder}
        description={labels.authEndpoint.description}
        key={form.key("auth_endpoint")}
      />
      <TextInput
        {...form.getInputProps("credential_id")}
        withAsterisk
        label={labels.credentialId.label}
        placeholder={labels.credentialId.placeholder}
        description={labels.credentialId.description}
        key={form.key("credential_id")}
      />
    </>
  );
}

/** The create form values the inline credential inputs bind to. */
type CredentialValues = {
  credential: string;
  password: string;
};

/** The Password Manager's two part inline credential, rendered
 * while the Database credential source is selected: the API key
 * client secret and the master password, stored encrypted
 * together. */
export function BitwardenCredentialInputs<V extends CredentialValues>({
  form,
  labels,
}: {
  form: UseFormReturnType<V>;
  labels: BitwardenLabels;
}) {
  return (
    <>
      <PasswordInput
        {...form.getInputProps("credential")}
        withAsterisk
        label={labels.credential}
        placeholder={labels.credentialPlaceholder}
        key={form.key("credential")}
      />
      <PasswordInput
        {...form.getInputProps("password")}
        withAsterisk
        label={labels.password.label}
        placeholder={labels.password.placeholder}
        description={BITWARDEN_PASSWORD_DESCRIPTION}
        key={form.key("password")}
      />
    </>
  );
}
