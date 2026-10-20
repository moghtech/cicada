import { UseFormReturnType } from "@mantine/form";
import { Types } from "cicada_client";
import { ReactNode } from "react";
import { Barbican } from "./barbican";
import { Cicada } from "./cicada";
import { OvhKms } from "./ovh";
import { Vault } from "./vault";

export type { CredentialSource } from "@/lib/kind-modules";
import type { CredentialSource } from "@/lib/kind-modules";
import {
  CREDENTIAL_SOURCE_DESCRIPTIONS as SHARED_SOURCE_DESCRIPTIONS,
  mergeKindValidators,
  type AnyCredentialSource,
  type AuthMode,
  type KindAuthModes,
  type KindIdentity,
  type ProviderKindLabels,
} from "@/lib/kind-modules";

/** All create form values are strings, except the selected kind,
 * auth mode and credential source. The provider is the connection:
 * the keys' locations on the KMS live on the encryption keys. */
export type CreateKeyProviderValues = {
  name: string;
  kind: Types.KeyProviderKind;
  endpoint: string;
  auth_endpoint: string;
  kms_id: string;
  credential_id: string;
  /** Vault only (sent for no other kind): the provider's Vault
   * settings, empty when unset. */
  namespace: string;
  kv_mount: string;
  auth_mount: string;
  /** Kinds with auth modes (Cicada): how the provider authenticates,
   * which decides whether `credential_id` is sent. */
  auth_mode: AuthMode;
  credential_source: CredentialSource;
  credential: string;
  certificate: string;
  certificate_key: string;
  encryption_key: string;
  token_path: string;
  certificate_path: string;
  certificate_key_path: string;
  /** The workload identity (`Identity` source, sent for no other):
   * the token file path, and the kind's companions (Vault's role,
   * Barbican's federation idp / protocol / project). */
  jwt_path: string;
  role: string;
  federation_idp: string;
  federation_protocol: string;
  project_id: string;
};

/** Where a key provider's KMS credential lives: encrypted on the
 * database under a bootstrap key, files on the Core host, or none
 * with a workload identity. */
export const CREDENTIAL_SOURCE_DESCRIPTIONS: Record<CredentialSource, string> =
  {
    ...SHARED_SOURCE_DESCRIPTIONS,
    Database:
      "The credential is stored on the database, encrypted under a bootstrap key of any kind. A Database key leaves a database breach enough to read it; an External key chains this provider behind another.",
    File: "The credential is read from files on the Core host.",
  };

/** Everything the frontend needs to support a key provider kind
 * beyond the shared name / kind fields. New provider kinds
 * implement this in their own file and register in [KIND_MODULES]. */
export interface KeyProviderKindModule {
  /** One line explanation of the kind, shown on the provider's page. */
  description: string;
  /** Validators for the kind specific fields (connection and
   * credential inputs). Only run while the kind is selected. */
  validate: Record<
    string,
    (value: string, values: CreateKeyProviderValues) => string | null
  >;
  /** Connection inputs rendered below the kind selector (the
   * credential source decides which apply: a workload identity
   * takes no credential id). */
  Fields: (props: {
    form: UseFormReturnType<CreateKeyProviderValues>;
    credentialSource?: AnyCredentialSource;
  }) => ReactNode;
  /** Credential inputs for the selected credential source,
   * rendered below the Credential Storage selector. Kinds with
   * auth modes label them by the selected mode. The workload
   * identity's inputs are the form's own (see [IdentityFields]). */
  CredentialFields: (props: {
    form: UseFormReturnType<CreateKeyProviderValues>;
    credentialSource: Exclude<CredentialSource, "Identity">;
    authMode: AuthMode;
  }) => ReactNode;
  /** Labels for the provider page's config inputs. */
  labels: ProviderKindLabels;
  /** The kind's auth modes (Cicada): an Auth select follows the
   * kind fields, and the credential labels follow the mode. */
  auth?: KindAuthModes;
  /** The kind's workload identity (Vault, Barbican, Cicada): the
   * `Identity` credential source is offered, with the kind's
   * companion inputs. */
  identity?: KindIdentity;
}

export const KIND_MODULES: Record<
  Types.KeyProviderKind,
  KeyProviderKindModule
> = {
  [Types.KeyProviderKind.OvhKms]: OvhKms,
  [Types.KeyProviderKind.Barbican]: Barbican,
  [Types.KeyProviderKind.Vault]: Vault,
  [Types.KeyProviderKind.Cicada]: Cicada,
};

/** One line explanation of the kind, shown on the provider's page. */
export function kindDescription(
  kind: Types.KeyProviderKind,
): string | undefined {
  return KIND_MODULES[kind]?.description;
}

/** Display label for a provider kind. */
export function kindLabel(kind: Types.KeyProviderKind): string {
  switch (kind) {
    case Types.KeyProviderKind.OvhKms:
      return "OVH KMS";
    case Types.KeyProviderKind.Barbican:
      return "Barbican";
    case Types.KeyProviderKind.Vault:
      return "Vault / OpenBao";
    case Types.KeyProviderKind.Cicada:
      return "Cicada";
  }
}

/** Merge the module validators, gated on their kind being selected. */
export function kindValidators() {
  return mergeKindValidators<CreateKeyProviderValues>(KIND_MODULES);
}
