import { UseFormReturnType } from "@mantine/form";
import { Types } from "cicada_client";
import { ReactNode } from "react";
import { Barbican } from "./barbican";
import { Cicada } from "./cicada";
import { Vault } from "./vault";

export type { CredentialSource } from "@/lib/kind-modules";
import type { CredentialSource } from "@/lib/kind-modules";
import {
  mergeKindValidators,
  type AnyCredentialSource,
  type AuthMode,
  type KindAuthModes,
  type KindIdentity,
  type ProviderKindLabels,
} from "@/lib/kind-modules";
import { validateRemoteEnvironmentRef } from "@/lib/environment";
import { vaultLocationError } from "@/kinds/shared/connections";

/** All create form values are strings, except the selected kind
 * and credential source. Kind specific fields are listed
 * explicitly. The provider is just the connection: mode / path /
 * field / environment live on its secret mappings. */
export type CreateSecretProviderValues = {
  name: string;
  kind: Types.SecretProviderKind;
  cache_ttl_secs: string;
  endpoint: string;
  auth_endpoint: string;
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
  encryption_key: string;
  token_path: string;
  /** The workload identity (`Identity` source, sent for no other):
   * the token file path, and the kind's companions (Vault's role,
   * Barbican's federation idp / protocol / project). */
  jwt_path: string;
  role: string;
  federation_idp: string;
  federation_protocol: string;
  project_id: string;
};

/** Everything the frontend needs to support a secret provider kind
 * beyond the shared name / kind fields. New provider kinds
 * implement this in their own file and register in [KIND_MODULES]. */
export interface SecretProviderKindModule {
  /** One line explanation of the kind, shown on the provider's page. */
  description: string;
  /** Labels for the create form's credential inputs and the
   * provider page's config inputs. */
  labels: ProviderKindLabels;
  /** The kind's auth modes (Cicada): an Auth select follows the
   * kind fields, and the credential labels follow the mode. */
  auth?: KindAuthModes;
  /** The kind's workload identity (every kind): the `Identity`
   * credential source is offered, with the kind's companion
   * inputs. */
  identity?: KindIdentity;
  /** The mapping modes the kind supports. Default: all. */
  modes?: Types.SecretMappingMode[];
  /** Validators for the kind specific fields.
   * Only run while the kind is selected. */
  validate: Record<
    string,
    (value: string, values: CreateSecretProviderValues) => string | null
  >;
  /** Inputs rendered below the kind selector while selected (the
   * credential source decides which apply: a workload identity
   * takes no credential id). */
  Fields: (props: {
    form: UseFormReturnType<CreateSecretProviderValues>;
    credentialSource?: AnyCredentialSource;
  }) => ReactNode;
}

export const KIND_MODULES: Record<
  Types.SecretProviderKind,
  SecretProviderKindModule
> = {
  [Types.SecretProviderKind.Vault]: Vault,
  [Types.SecretProviderKind.Barbican]: Barbican,
  [Types.SecretProviderKind.Cicada]: Cicada,
};

/** One line explanation of the kind, shown on the provider's page. */
export function kindDescription(
  kind: Types.SecretProviderKind,
): string | undefined {
  return KIND_MODULES[kind]?.description;
}

/** Display label for a provider kind. */
export function kindLabel(kind: Types.SecretProviderKind): string {
  switch (kind) {
    case Types.SecretProviderKind.Vault:
      return "Vault / OpenBao";
    case Types.SecretProviderKind.Barbican:
      return "Barbican";
    case Types.SecretProviderKind.Cicada:
      return "Cicada";
  }
}

/** The mapping modes a provider kind supports: a Cicada mapping
 * resolves a whole remote environment, so Map only. Every mode
 * while the kind is unknown. */
export function allowedModes(
  kind: Types.SecretProviderKind | undefined,
): Types.SecretMappingMode[] {
  return (
    (kind && KIND_MODULES[kind]?.modes) ??
    Object.values(Types.SecretMappingMode)
  );
}

/** Why a Cicada mapping cannot use Path mode: the server's 400. */
const CICADA_MAP_ONLY =
  "Cicada mappings resolve a whole remote environment: use Map mode";

/** How a secret mapping maps variable names onto the provider's
 * remote store. */
export const MODE_DESCRIPTIONS: Record<Types.SecretMappingMode, string> = {
  [Types.SecretMappingMode.Map]:
    "One remote secret holds every name as a key -> value map. One fetch per TTL serves all names.",
  [Types.SecretMappingMode.Path]:
    "Each name is its own remote secret under the configured path.",
};

/** [MODE_DESCRIPTIONS], worded for the provider kind: a Cicada
 * mapping's map is a whole remote environment. */
export function modeDescription(
  kind: Types.SecretProviderKind | undefined,
  mode: Types.SecretMappingMode,
): string {
  return kind === Types.SecretProviderKind.Cicada &&
    mode === Types.SecretMappingMode.Map
    ? "One remote environment's resolved secrets serve every name. One fetch per TTL serves all names."
    : MODE_DESCRIPTIONS[mode];
}

/** Whether a mapping on a provider of the kind takes a `field` (the
 * key within each fetched KV secret): Vault only (the server
 * refuses one on any other kind), and while the kind is unknown. */
export function takesField(
  kind: Types.SecretProviderKind | undefined,
): boolean {
  return !kind || kind === Types.SecretProviderKind.Vault;
}

/** Labels for a secret mapping's `path` input. What the path means
 * depends on the provider kind (unknown until one is selected),
 * the mapping mode, and a Vault provider's `kvMount`: under one, the
 * path is the location under that mount, which a Path mode mapping
 * may leave empty (its names directly under the mount). */
export function mappingPathInput(
  kind: Types.SecretProviderKind | undefined,
  mode: Types.SecretMappingMode,
  kvMount?: string | null,
): {
  label: string;
  placeholder: string;
  description: string;
  required: boolean;
} {
  const map = mode === Types.SecretMappingMode.Map;
  switch (kind) {
    case Types.SecretProviderKind.Vault:
      if (kvMount) {
        return {
          label: "KV Path",
          placeholder: map ? "path/to/map-secret" : "path/to/folder",
          description: map
            ? `The KV v2 secret holding the name -> value map, under the KV mount ${kvMount}`
            : `Each name is read at this location under the KV mount ${kvMount}: path/{name}. Empty: the names directly under the mount`,
          required: map,
        };
      }
      return {
        label: "KV Path",
        placeholder: map ? "mount/path/to/map-secret" : "mount/path/to/folder",
        description: map
          ? "The KV v2 secret holding the name -> value map"
          : "Each name is read at this location: path/{name}",
        required: true,
      };
    case Types.SecretProviderKind.Cicada:
      return {
        label: "Remote Environment",
        placeholder: "env_… or app/prod",
        description:
          "The environment on the remote Core, by id (env_…, which survives renames) or path. The mapping serves its full resolved secrets: its ancestors', its own and its mappings' values.",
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
            description:
              "Each name is read from the secret named {prefix}{name}",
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
 * and mode, matching the server's requirements. Under a Vault
 * provider's `kvMount` the path is the location under that mount
 * (see [mappingPathInput]); without one, its first segment names the
 * mount. */
export function validateMappingPath(
  path: string,
  kind: Types.SecretProviderKind | undefined,
  mode: Types.SecretMappingMode,
  kvMount?: string | null,
): string | null {
  const map = mode === Types.SecretMappingMode.Map;
  switch (kind) {
    case Types.SecretProviderKind.Vault: {
      const trimmed = path?.trim().replace(/^\/+|\/+$/g, "") ?? "";
      if (!trimmed) {
        // Under a KV mount a Path mode mapping may read the names
        // directly under it; a map is a secret at a location.
        return kvMount && !map
          ? null
          : "KV path is required for Vault providers";
      }
      // Core's rule (it refuses the rest with this message): the path
      // reaches the KV url and must stay under its mount.
      const location = vaultLocationError(trimmed);
      if (location) return location;
      if (map && !kvMount && !trimmed.includes("/")) {
        return "Map mode needs the full location of the map secret (mount/sub/path)";
      }
      return null;
    }
    case Types.SecretProviderKind.Barbican:
      return map && !path?.trim()
        ? "Map mode needs the name of the secret holding the map"
        : null;
    case Types.SecretProviderKind.Cicada:
      return map ? validateRemoteEnvironmentRef(path ?? "") : CICADA_MAP_ONLY;
    default:
      // Without a provider the kind is unknown; the (required)
      // provider selection gates submission instead.
      return null;
  }
}

/** Merge the module validators, gated on their kind being selected. */
export function kindValidators() {
  return mergeKindValidators<CreateSecretProviderValues>(KIND_MODULES);
}
