import { InfoRow } from "@/encryption-key";
import { UseFormReturnType } from "@mantine/form";
import { Types } from "cicada_client";
import { ReactNode } from "react";
import { Barbican } from "./barbican";
import { Vault } from "./vault";

export { InfoRow };

/** Where the provider credential lives: encrypted on the database
 * under an encryption key, or a file on the Core host. */
export type CredentialSource = "Database" | "File";

/** All create form values are strings, except the selected kind /
 * mode / credential source and the environments list. Kind
 * specific fields are listed explicitly (unlike the encryption
 * key form's index signature) because `environments: string[]`
 * cannot share an index signature with the string fields. */
export type CreateSecretProviderValues = {
  name: string;
  kind: Types.SecretProviderKind;
  mode: Types.SecretProviderMode;
  environments: string[];
  cache_ttl_secs: string;
  endpoint: string;
  auth_endpoint: string;
  credential_id: string;
  credential_source: CredentialSource;
  credential: string;
  encryption_key: string;
  token_path: string;
  path: string;
  field: string;
};

/** Everything the frontend needs to support a secret provider kind
 * beyond the shared name / kind / mode / environments fields. New
 * provider kinds implement this in their own file and register in
 * [KIND_MODULES]. */
export interface SecretProviderKindModule {
  /** One line explanation of the kind, shown on the provider's page. */
  description: string;
  /** Labels for the credential inputs shared by the create form
   * (the kind determines what the credential actually is). */
  credential: {
    /** Inline credential input label, eg. "Vault Token". */
    inline: string;
    inlinePlaceholder: string;
    /** Credential file path input label. */
    file: string;
    filePlaceholder: string;
  };
  /** Validators for the kind specific fields.
   * Only run while the kind is selected. */
  validate: Record<
    string,
    (value: string, values: CreateSecretProviderValues) => string | null
  >;
  /** Inputs rendered below the mode selector while selected. */
  Fields: (props: {
    form: UseFormReturnType<CreateSecretProviderValues>;
    mode: Types.SecretProviderMode;
  }) => ReactNode;
  /** Kind specific config summary, rendered on the provider's page. */
  Info?: (props: { provider: Types.SecretProviderRecord }) => ReactNode;
}

export const CREDENTIAL_SOURCE_DESCRIPTIONS: Record<
  CredentialSource,
  string
> = {
  Database:
    "The credential is stored on the database, encrypted under an encryption key.",
  File: "The credential is read from a file on the Core host, so it can be rotated externally.",
};

/** The credential row on a provider's page: the stored-encrypted
 * marker, or the Core host file path. */
export function CredentialInfo({
  provider,
  fileLabel,
}: {
  provider: Types.SecretProviderRecord;
  fileLabel: string;
}) {
  if (provider.credential_set) {
    return <InfoRow label="Credential">Encrypted on database</InfoRow>;
  }
  return <InfoRow label={fileLabel}>{provider.token_path}</InfoRow>;
}

export const KIND_MODULES: Record<
  Types.SecretProviderKind,
  SecretProviderKindModule
> = {
  [Types.SecretProviderKind.Vault]: Vault,
  [Types.SecretProviderKind.Barbican]: Barbican,
};

/** Kind specific config summary on the secret provider page. */
export function SecretProviderKindInfo({
  provider,
}: {
  provider: Types.SecretProviderRecord;
}) {
  const Info = KIND_MODULES[provider.kind]?.Info;
  return Info ? <Info provider={provider} /> : null;
}

/** One line explanation of the kind, shown on the provider's page. */
export function kindDescription(
  kind: Types.SecretProviderKind,
): string | undefined {
  return KIND_MODULES[kind]?.description;
}

export const MODE_DESCRIPTIONS: Record<Types.SecretProviderMode, string> = {
  [Types.SecretProviderMode.Map]:
    "One remote secret holds every name as a key -> value map. One fetch per TTL serves all names.",
  [Types.SecretProviderMode.Path]:
    "Each name is its own remote secret under the configured path.",
};

/** Merge the module validators, gated on their kind being selected.
 * A field shared by multiple kinds runs its selected kind's validator. */
export function kindValidators() {
  const perField: Record<
    string,
    [string, SecretProviderKindModule["validate"][string]][]
  > = {};
  for (const [kind, module] of Object.entries(KIND_MODULES)) {
    for (const [field, validate] of Object.entries(module.validate)) {
      (perField[field] ??= []).push([kind, validate]);
    }
  }
  return Object.fromEntries(
    Object.entries(perField).map(([field, entries]) => [
      field,
      (value: string, values: CreateSecretProviderValues) => {
        for (const [kind, validate] of entries) {
          if (values.kind === kind) return validate(value, values);
        }
        return null;
      },
    ]),
  );
}
