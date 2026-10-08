import { type SecretProviderKindModule } from ".";
import {
  BARBICAN_CONNECTION_VALIDATORS,
  BARBICAN_LABELS,
  BarbicanConnectionFields,
} from "@/kinds/shared/connections";

/** Everything OpenStack Key Manager (Barbican) specific in the
 * frontend: create form fields + validation (the connection is the
 * key providers' too). The remote secret names / prefixes live on
 * the provider's mappings. */
export const Barbican: SecretProviderKindModule = {
  description:
    "The connection to an OpenStack Key Manager (Barbican), authenticated against Keystone with an application credential. Mappings configure which remote secrets serve which environments.",
  labels: BARBICAN_LABELS,
  validate: BARBICAN_CONNECTION_VALIDATORS,
  Fields: BarbicanConnectionFields,
};
