import { PasswordInput, TextInput } from "@mantine/core";
import { type ProviderKindModule } from ".";
import {
  VAULT_CONNECTION_VALIDATORS,
  VAULT_IDENTITY,
  VAULT_LABELS,
  VaultConnectionFields,
} from "@/kinds/shared/connections";
import { identityValidators } from "@/lib/kind-modules";

/** Everything HashiCorp Vault / OpenBao specific in the frontend:
 * create form fields + validation, and the provider page config
 * labels. The KV locations of the keys live on the encryption keys,
 * the KV paths of the secrets on the mappings. */
export const Vault: ProviderKindModule = {
  description:
    "The connection to a HashiCorp Vault or OpenBao, authenticated with a token, via AppRole, or with a workload identity (the JWT login). Keys created on it are stored as KV v2 secrets; mappings configure which KV paths serve which environments.",
  labels: VAULT_LABELS,
  identity: VAULT_IDENTITY,
  validate: {
    ...VAULT_CONNECTION_VALIDATORS,
    ...identityValidators(VAULT_IDENTITY),
    credential: (credential, values) =>
      values.credential_source === "Database" && !credential
        ? "Token is required for Vault providers"
        : null,
    token_path: (token_path, values) =>
      values.credential_source === "File" && !token_path?.trim()
        ? "Token file path is required for Vault providers"
        : null,
  },
  Fields: VaultConnectionFields,
  CredentialFields: ({ form, credentialSource }) =>
    credentialSource === "Database" ? (
      <PasswordInput
        {...form.getInputProps("credential")}
        withAsterisk
        label={VAULT_LABELS.credential}
        placeholder={VAULT_LABELS.credentialPlaceholder}
        key={form.key("credential")}
      />
    ) : (
      <TextInput
        {...form.getInputProps("token_path")}
        withAsterisk
        label={VAULT_LABELS.tokenPath}
        placeholder={VAULT_LABELS.tokenPathPlaceholder}
        key={form.key("token_path")}
      />
    ),
};
