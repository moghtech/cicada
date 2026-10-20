import { type SecretProviderKindModule } from ".";
import {
  VAULT_CONNECTION_VALIDATORS,
  VAULT_IDENTITY,
  VAULT_LABELS,
  VaultConnectionFields,
} from "@/kinds/shared/connections";
import { identityValidators } from "@/lib/kind-modules";

/** Everything HashiCorp Vault / OpenBao specific in the frontend:
 * create form fields + validation (the connection is the key
 * providers' too). The KV locations live on the provider's
 * mappings. */
export const Vault: SecretProviderKindModule = {
  description:
    "The connection to a HashiCorp Vault or OpenBao KV v2 secrets engine, authenticated with a token, via AppRole, or with a workload identity (the JWT login). Mappings configure which KV paths serve which environments.",
  labels: VAULT_LABELS,
  identity: VAULT_IDENTITY,
  validate: {
    ...VAULT_CONNECTION_VALIDATORS,
    ...identityValidators(VAULT_IDENTITY),
  },
  Fields: VaultConnectionFields,
};
