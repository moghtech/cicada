import { InfoRow } from "@/encryption-key";
import { UseFormReturnType } from "@mantine/form";
import { Types } from "cicada_client";
import { ReactNode } from "react";
import { Barbican } from "./barbican";
import { OvhKms } from "./ovh";
import { Vault } from "./vault";

export { InfoRow };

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
  /** Kind specific config summary, rendered on the provider's page. */
  Info: (props: { provider: Types.KeyProviderRecord }) => ReactNode;
}

/** The credential rows on a provider's page: the stored-encrypted
 * marker, or the Core host file paths. */
export function CredentialInfo({
  provider,
  fileLabel,
}: {
  provider: Types.KeyProviderRecord;
  fileLabel: string;
}) {
  if (provider.credential_set) {
    return <InfoRow label="Credential">Encrypted on database</InfoRow>;
  }
  return (
    <>
      {provider.token_path && (
        <InfoRow label={fileLabel}>{provider.token_path}</InfoRow>
      )}
      {provider.certificate_path && (
        <InfoRow label="Certificate File">{provider.certificate_path}</InfoRow>
      )}
      {provider.certificate_key_path && (
        <InfoRow label="Certificate Key File">
          {provider.certificate_key_path}
        </InfoRow>
      )}
    </>
  );
}

export const KIND_MODULES: Record<Types.KeyProviderKind, KeyProviderKindModule> =
  {
    [Types.KeyProviderKind.OvhKms]: OvhKms,
    [Types.KeyProviderKind.Barbican]: Barbican,
    [Types.KeyProviderKind.Vault]: Vault,
  };

/** Kind specific config summary on the key provider page. */
export function KeyProviderKindInfo({
  provider,
}: {
  provider: Types.KeyProviderRecord;
}) {
  const Info = KIND_MODULES[provider.kind]?.Info;
  return Info ? <Info provider={provider} /> : null;
}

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
