import { InfoRow } from "@/encryption-key";
import { UseFormReturnType } from "@mantine/form";
import { Types } from "cicada_client";
import { ReactNode } from "react";
import { Barbican } from "./barbican";
import { Vault } from "./vault";

export { InfoRow };

export type { CredentialSource } from "@/lib/kind-modules";
import type { CredentialSource } from "@/lib/kind-modules";
import { mergeKindValidators } from "@/lib/kind-modules";

/** All create form values are strings, except the selected kind
 * and credential source. Kind specific fields are listed
 * explicitly. The provider is just the connection: mode / path /
 * field / environments live on its secret mappings. */
export type CreateSecretProviderValues = {
  name: string;
  kind: Types.SecretProviderKind;
  cache_ttl_secs: string;
  endpoint: string;
  auth_endpoint: string;
  credential_id: string;
  credential_source: CredentialSource;
  credential: string;
  encryption_key: string;
  token_path: string;
};

/** Everything the frontend needs to support a secret provider kind
 * beyond the shared name / kind fields. New provider kinds
 * implement this in their own file and register in [KIND_MODULES]. */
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
  /** Inputs rendered below the kind selector while selected. */
  Fields: (props: {
    form: UseFormReturnType<CreateSecretProviderValues>;
  }) => ReactNode;
  /** Kind specific config summary, rendered on the provider's page. */
  Info?: (props: { provider: Types.SecretProviderRecord }) => ReactNode;
}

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

/** How a secret mapping maps variable names onto the provider's
 * remote store. */
export const MODE_DESCRIPTIONS: Record<Types.SecretMappingMode, string> = {
  [Types.SecretMappingMode.Map]:
    "One remote secret holds every name as a key -> value map. One fetch per TTL serves all names.",
  [Types.SecretMappingMode.Path]:
    "Each name is its own remote secret under the configured path.",
};

/** Labels for a secret mapping's `path` input. What the path means
 * depends on the provider kind (unknown until one is selected)
 * and the mapping mode. */
export function mappingPathInput(
  kind: Types.SecretProviderKind | undefined,
  mode: Types.SecretMappingMode,
): {
  label: string;
  placeholder: string;
  description: string;
  required: boolean;
} {
  const map = mode === Types.SecretMappingMode.Map;
  switch (kind) {
    case Types.SecretProviderKind.Vault:
      return {
        label: "KV Path",
        placeholder: map ? "mount/path/to/map-secret" : "mount/path/to/folder",
        description: map
          ? "The KV v2 secret holding the name -> value map"
          : "Each name is read at this location: path/{name}",
        required: true,
      };
    case Types.SecretProviderKind.Barbican:
      return map
        ? {
            label: "Map Secret Name",
            placeholder: "The secret holding the name -> value map",
            description: "The Barbican secret holding the name -> value map",
            required: true,
          }
        : {
            label: "Name Prefix (Optional)",
            placeholder: "Prefix prepended to each name, eg. cicada/",
            description: "Each name is read from the secret named {prefix}{name}",
            required: false,
          };
    default:
      return {
        label: "Path",
        placeholder: map
          ? "The remote location of the map secret"
          : "The remote location names are read under",
        description: "Select a provider for kind specific guidance",
        required: map,
      };
  }
}

/** Validate a secret mapping's `path` against the provider kind
 * and mode, matching the server's requirements. */
export function validateMappingPath(
  path: string,
  kind: Types.SecretProviderKind | undefined,
  mode: Types.SecretMappingMode,
): string | null {
  const map = mode === Types.SecretMappingMode.Map;
  switch (kind) {
    case Types.SecretProviderKind.Vault: {
      const trimmed = path?.trim().replace(/^\/+|\/+$/g, "") ?? "";
      if (!trimmed) return "KV path is required for Vault providers";
      if (map && !trimmed.includes("/")) {
        return "Map mode needs the full location of the map secret (mount/sub/path)";
      }
      return null;
    }
    case Types.SecretProviderKind.Barbican:
      return map && !path?.trim()
        ? "Map mode needs the name of the secret holding the map"
        : null;
    default:
      // Without a provider the kind is unknown; the (required)
      // provider selection gates submission instead.
      return null;
  }
}

/** Merge the module validators, gated on their kind being selected. */
export function kindValidators() {
  return mergeKindValidators<CreateSecretProviderValues>(
    KIND_MODULES,
  );
}
