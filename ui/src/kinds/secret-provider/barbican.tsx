import { type SecretProviderKindModule } from ".";
import {
  BARBICAN_CONNECTION_VALIDATORS,
  BARBICAN_IDENTITY,
  BARBICAN_LABELS,
  BarbicanConnectionFields,
} from "@/kinds/shared/connections";
import { identityValidators } from "@/lib/kind-modules";

/** Everything OpenStack Key Manager (Barbican) specific in the
 * frontend: create form fields + validation (the connection is the
 * key providers' too). The remote secret names / prefixes live on
 * the provider's mappings. */
export const Barbican: SecretProviderKindModule = {
  description:
    "The connection to an OpenStack Key Manager (Barbican), authenticated against Keystone with an application credential or a workload identity (the federated login). Mappings configure which remote secrets serve which environments.",
  labels: BARBICAN_LABELS,
  identity: BARBICAN_IDENTITY,
  validate: {
    ...BARBICAN_CONNECTION_VALIDATORS,
    ...identityValidators(BARBICAN_IDENTITY),
  },
  Fields: BarbicanConnectionFields,
};
