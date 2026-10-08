import { PasswordInput, TextInput } from "@mantine/core";
import { type KeyProviderKindModule } from ".";
import {
  BARBICAN_CONNECTION_VALIDATORS,
  BARBICAN_LABELS,
  BarbicanConnectionFields,
} from "@/kinds/shared/connections";

/** Everything OpenStack Key Manager (Barbican) specific in the
 * frontend: create form fields + validation, and the provider
 * page config labels. */
export const Barbican: KeyProviderKindModule = {
  description:
    "The connection to an OpenStack Key Manager (Barbican), authenticated against Keystone with an application credential. Keys created on it are stored as Key Manager secrets.",
  validate: {
    ...BARBICAN_CONNECTION_VALIDATORS,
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
  Fields: BarbicanConnectionFields,
  CredentialFields: ({ form, credentialSource }) =>
    credentialSource === "Database" ? (
      <PasswordInput
        {...form.getInputProps("credential")}
        withAsterisk
        label={BARBICAN_LABELS.credential}
        placeholder={BARBICAN_LABELS.credentialPlaceholder}
        key={form.key("credential")}
      />
    ) : (
      <TextInput
        {...form.getInputProps("token_path")}
        withAsterisk
        label={BARBICAN_LABELS.tokenPath}
        placeholder={BARBICAN_LABELS.tokenPathPlaceholder}
        key={form.key("token_path")}
      />
    ),
  labels: BARBICAN_LABELS,
};
