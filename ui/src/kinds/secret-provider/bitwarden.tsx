import { type SecretProviderKindModule } from ".";
import {
  BITWARDEN_LABELS,
  BITWARDEN_CONNECTION_VALIDATORS,
  BitwardenConnectionFields,
  BitwardenCredentialInputs,
  bitwardenPasswordValidator,
} from "@/kinds/bitwarden-connection";

/** Everything Bitwarden / Vaultwarden specific in the frontend:
 * create form fields + validation. The vault is end to end
 * encrypted, so the credential has two parts: the personal API
 * key (client id + secret) and the account master password. The
 * items / folders read live on the provider's mappings. The
 * connection strings and inputs are shared with the key provider
 * module. */
export const Bitwarden: SecretProviderKindModule = {
  description:
    "The connection to a Bitwarden or Vaultwarden Password Manager vault. The vault is end to end encrypted, so Core decrypts it with the API key and master password: use a dedicated account holding only Cicada material. Mappings configure which items serve which environments.",
  labels: BITWARDEN_LABELS,
  validate: {
    ...BITWARDEN_CONNECTION_VALIDATORS,
    // `credential` / `token_path` are checked by the shared form.
    password: bitwardenPasswordValidator,
  },
  Fields: ({ form }) => (
    <BitwardenConnectionFields form={form} labels={BITWARDEN_LABELS} />
  ),
  CredentialFields: ({ form }) => (
    <BitwardenCredentialInputs form={form} labels={BITWARDEN_LABELS} />
  ),
};
