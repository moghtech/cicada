import { PasswordInput, TextInput } from "@mantine/core";
import { type ProviderKindModule } from ".";
import {
  BARBICAN_CONNECTION_VALIDATORS,
  BARBICAN_IDENTITY,
  BARBICAN_LABELS,
  BarbicanConnectionFields,
} from "@/kinds/shared/connections";
import { identityValidators } from "@/lib/kind-modules";

/** Everything OpenStack Key Manager (Barbican) specific in the
 * frontend: create form fields + validation, and the provider page
 * config labels. The remote secret names / prefixes live on the
 * provider's mappings. */
export const Barbican: ProviderKindModule = {
  description:
    "The connection to an OpenStack Key Manager (Barbican), authenticated against Keystone with an application credential or a workload identity (the federated login). Keys created on it are stored as Key Manager secrets; mappings configure which remote secrets serve which environments.",
  labels: BARBICAN_LABELS,
  identity: BARBICAN_IDENTITY,
  validate: {
    ...BARBICAN_CONNECTION_VALIDATORS,
    ...identityValidators(BARBICAN_IDENTITY),
    credential: (credential, values) =>
      values.credential_source === "Database" && !credential
        ? "Application credential secret is required"
        : null,
    token_path: (token_path, values) =>
      values.credential_source === "File" && !token_path?.trim()
        ? "Credential secret file path is required"
        : null,
  },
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
};
