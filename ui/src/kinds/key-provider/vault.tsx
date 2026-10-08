import { PasswordInput, TextInput } from "@mantine/core";
import { type KeyProviderKindModule } from ".";
import {
  VAULT_CONNECTION_VALIDATORS,
  VAULT_LABELS,
  VaultConnectionFields,
} from "@/kinds/shared/connections";

/** Everything HashiCorp Vault / OpenBao specific in the frontend:
 * create form fields + validation, and the provider page config
 * labels. The KV locations of the keys live on the encryption
 * keys. */
export const Vault: KeyProviderKindModule = {
  description:
    "The connection to a HashiCorp Vault or OpenBao, authenticated with a token or via AppRole. Keys created on it are stored as KV v2 secrets.",
  validate: {
    ...VAULT_CONNECTION_VALIDATORS,
    credential: (credential, values) =>
      values.credential_source === "Database" && !credential
        ? "Token is required for Vault providers"
        : null,
    token_path: (token_path, values) =>
      values.credential_source === "File" && !token_path?.trim()
        ? "Token file path is required for Vault providers"
        : null,
  },
  secretFields: ["credential"],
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
  labels: VAULT_LABELS,
};
