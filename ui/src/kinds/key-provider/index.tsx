import { UseFormReturnType } from "@mantine/form";
import { Types } from "cicada_client";
import { ReactNode } from "react";
import { Barbican } from "./barbican";
import { OvhKms } from "./ovh";
import { Vault } from "./vault";

export type { CredentialSource } from "@/lib/kind-modules";
import type { CredentialSource } from "@/lib/kind-modules";
import { mergeKindValidators } from "@/lib/kind-modules";

/** All create form values are strings, except the selected kind
 * and credential source. The provider is the connection: the
 * keys' locations on the KMS live on the encryption keys. */
export type CreateKeyProviderValues = {
  name: string;
  kind: Types.KeyProviderKind;
  endpoint: string;
  auth_endpoint: string;
  kms_id: string;
  credential_id: string;
  credential_source: CredentialSource;
  credential: string;
  certificate: string;
  certificate_key: string;
  encryption_key: string;
  token_path: string;
  certificate_path: string;
  certificate_key_path: string;
};

/** Where a key provider's KMS credential lives: encrypted on the
 * database under a local bootstrap key, or files on the Core
 * host. */
export const CREDENTIAL_SOURCE_DESCRIPTIONS: Record<CredentialSource, string> =
  {
    Database:
      "The credential is stored on the database, encrypted under a local Disk or Memory bootstrap key.",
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
  /** Connection inputs rendered below the kind selector. */
  Fields: (props: {
    form: UseFormReturnType<CreateKeyProviderValues>;
  }) => ReactNode;
  /** Credential inputs for the selected credential source,
   * rendered below the Credential Storage selector. */
  CredentialFields: (props: {
    form: UseFormReturnType<CreateKeyProviderValues>;
    credentialSource: CredentialSource;
  }) => ReactNode;
  /** Form fields holding secret material, stripped from the
   * localStorage draft by the create form. */
  secretFields: string[];
  /** Labels for the provider page's config inputs (the kind
   * determines what the endpoint and credential actually are). */
  labels: {
    endpoint: string;
    endpointPlaceholder: string;
    /** Inline credential input label, eg. "Vault Token". */
    credential: string;
    credentialPlaceholder: string;
    /** Credential file path input label. */
    tokenPath: string;
    tokenPathPlaceholder: string;
  };
}

export const KIND_MODULES: Record<
  Types.KeyProviderKind,
  KeyProviderKindModule
> = {
  [Types.KeyProviderKind.OvhKms]: OvhKms,
  [Types.KeyProviderKind.Barbican]: Barbican,
  [Types.KeyProviderKind.Vault]: Vault,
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
  }
}

/** Every registered module's secret form fields, stripped from
 * the persisted create-form draft. */
export function kindSecretFields(): string[] {
  return Object.values(KIND_MODULES).flatMap((module) => module.secretFields);
}

/** Merge the module validators, gated on their kind being selected. */
export function kindValidators() {
  return mergeKindValidators<CreateKeyProviderValues>(KIND_MODULES);
}
