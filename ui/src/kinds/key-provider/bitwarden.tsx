import { TextInput } from "@mantine/core";
import { type KeyProviderKindModule } from ".";
import {
  BITWARDEN_LABELS,
  BITWARDEN_TOKEN_PATH_DESCRIPTION,
  BITWARDEN_CONNECTION_VALIDATORS,
  BitwardenConnectionFields,
  BitwardenCredentialInputs,
  bitwardenPasswordValidator,
} from "@/kinds/bitwarden-connection";

/** Everything Bitwarden / Vaultwarden specific in the frontend:
 * create form fields + validation, and the provider page config
 * labels. The vault is end to end encrypted, so the credential
 * has two parts: the personal API key (client id + secret) and
 * the account master password. The items holding the keys live
 * on the encryption keys. The connection strings and inputs are
 * shared with the secret provider module. */
export const Bitwarden: KeyProviderKindModule = {
  description:
    "The connection to a Bitwarden or Vaultwarden Password Manager vault. The vault is end to end encrypted, so Core decrypts it with the API key and master password: use a dedicated account holding only Cicada material. Keys created on it are stored as the password of a login item.",
  validate: {
    ...BITWARDEN_CONNECTION_VALIDATORS,
    credential: (credential, values) =>
      values.credential_source === "Database" && !credential
        ? "API key client secret is required for Bitwarden providers"
        : null,
    password: bitwardenPasswordValidator,
    token_path: (token_path, values) =>
      values.credential_source === "File" && !token_path?.trim()
        ? "Credential file path is required for Bitwarden providers"
        : null,
  },
  secretFields: ["credential", "password"],
  Fields: ({ form }) => (
    <BitwardenConnectionFields form={form} labels={BITWARDEN_LABELS} />
  ),
  CredentialFields: ({ form, credentialSource }) =>
    credentialSource === "Database" ? (
      <BitwardenCredentialInputs form={form} labels={BITWARDEN_LABELS} />
    ) : (
      <TextInput
        {...form.getInputProps("token_path")}
        withAsterisk
        label={BITWARDEN_LABELS.tokenPath}
        placeholder={BITWARDEN_LABELS.tokenPathPlaceholder}
        description={BITWARDEN_TOKEN_PATH_DESCRIPTION}
        key={form.key("token_path")}
      />
    ),
  labels: BITWARDEN_LABELS,
};
